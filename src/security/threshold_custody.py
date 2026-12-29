"""Shamir `(k, n)` Threshold Custodial Key-Split & Break-Glass Governance Broker.

Eliminates single-custodian / single-secret root compromise for constitutional
and break-glass operations using 100% standard-library textbook primitives:
1. Information-Theoretic Shamir (1979) Polynomial Secret Sharing over `GF(2^521 - 1)`:
   - Splits a fresh 256-bit (32-byte) break-glass root secret across `n` distinct
     custodians (`2 <= k <= n <= 16`) by evaluating a degree `k - 1` polynomial
     `f(x) = s + a_1*x + ... + a_{k-1}*x^{k-1} mod p` (`p = 2^521 - 1`, standard
     NIST/Mersenne prime `M521`) using CSPRNG `secrets.randbelow(p)` coefficients.
   - Any `k - 1` shares leak **zero** bits of information about `s`.
2. Ledger-Anchored Manifests, Active Split Registry & Verifiable Share Commitments:
   - Enforces unique active `split_id` per tenant and cross-verifies `ThresholdSplitManifest`
     against live `TamperEvidentAuditLog` (`THRESHOLD_SHAMIR_SPLIT_CREATED`) so
     manifests from empty/other ledgers or superseded splits fail closed.
   - Verifies per-custodian HKDF-SHA512 MAC + manifest share commitment *before*
     Lagrange interpolation, and verifies **every** extra (`> k`) submitted share
     against the reconstructed degree-`(k-1)` polynomial `f(x_j) == y_j mod p`.
3. Zero-Exposure Ephemeral Break-Glass Authorization:
   - Reconstructs `s` at `x = 0` in ephemeral memory, verifies `HMAC-SHA512(s, ...)`
     matches `manifest.secret_verifier_sha512`, zeroes temporary `bytearray` material,
     and seals a single-use, payload-bound `threshold:break-glass-receipt-v1`
     capability receipt without ever returning raw secret bytes to agent context!
"""

from __future__ import annotations

import base64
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
from src.security.ai_firewall import FirewallBlockedError, _precheck_json_nesting_depth
from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError, KeyLifecycleError, KeyState
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import PolicyEngine
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


MERSENNE_PRIME_521: int = (1 << 521) - 1
SHARE_HEX_LEN: int = 132

THRESHOLD_MANIFEST_PURPOSE = "threshold:split-manifest-v1"
BREAK_GLASS_RECEIPT_PURPOSE = "threshold:break-glass-receipt-v1"

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")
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
_WS_RE = re.compile(r"\s+")
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class ThresholdCustodyError(PermissionError):
    """Base fail-closed error for Shamir threshold key-splitting and break-glass ceremonies."""


class ThresholdQuorumInsufficientError(ThresholdCustodyError):
    """Raised when fewer than `k` distinct, valid, unrevoked custodian shares are presented."""


class ThresholdShareTamperError(ThresholdCustodyError):
    """Raised when a custodian share fails HKDF MAC, commitment, polynomial, epoch, or split binding."""


class BreakGlassReceiptError(ThresholdCustodyError):
    """Raised when a `threshold:break-glass-receipt-v1` envelope fails verification or is replayed."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex_len(value: object, expected_len: int) -> bool:
    return isinstance(value, str) and len(value) == expected_len and all(ch in _HEX_CHARS for ch in value)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key '{k}' in threshold custody JSON.")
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


def _scan_string_buckets(
    buckets: Sequence[Sequence[str]],
    *,
    registered_secrets: Sequence[str],
) -> None:
    secret_bytes_list = tuple(s.encode("utf-8") for s in registered_secrets)
    for bucket in buckets:
        if not bucket:
            continue
        for probe in (" ".join(bucket), "".join(bucket)):
            unq = _unquote_fixed_point(probe)
            if any(unicodedata.category(ch) == "Cf" for ch in unq):
                raise ThresholdCustodyError("Encoded Unicode format/BiDi character blocked from break-glass payload.")
            nfkc = unicodedata.normalize("NFKC", unq)
            poison = _detect_prompt_poisoning(unq) or _detect_prompt_poisoning(nfkc)
            if poison is not None:
                raise ThresholdCustodyError(f"Prompt poisoning blocked from break-glass payload ({poison}).")
            no_ws = _WS_RE.sub("", nfkc)
            low_no_ws = no_ws.lower()
            for spat in _HIGH_CONF_SECRET_PATTERNS:
                if spat.search(nfkc):
                    raise ThresholdCustodyError("Credential pattern blocked from break-glass payload.")
            for sec, sec_b in zip(registered_secrets, secret_bytes_list):
                if sec in unq or sec in nfkc or sec in no_ws:
                    raise ThresholdCustodyError("Registered runtime secret blocked from break-glass payload.")
                sec_hex = sec_b.hex()
                if len(sec_hex) >= 10 and (sec_hex in low_no_ws or sec_hex[1:-1] in low_no_ws):
                    raise ThresholdCustodyError("Hex-encoded runtime secret blocked from break-glass payload.")
                for bm in _b64_invariants(sec_b):
                    if bm in no_ws:
                        raise ThresholdCustodyError("Base64-encoded runtime secret blocked from break-glass payload.")

            for b64_m in _B64_TOKEN_RE.finditer(no_ws):
                tok = b64_m.group(0).replace("-", "+").replace("_", "/")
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
                            raise ThresholdCustodyError(
                                "Decoded Base64 runtime secret blocked from break-glass payload."
                            )
                    dec_text = dec.decode("utf-8", errors="ignore")
                    if dec_text:
                        if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                            raise ThresholdCustodyError("Decoded Base64 prompt worm blocked from break-glass payload.")
                        for spat in _HIGH_CONF_SECRET_PATTERNS:
                            if spat.search(dec_text):
                                raise ThresholdCustodyError(
                                    "Decoded Base64 credential pattern blocked from break-glass payload."
                                )


def _canonicalize_and_scan_action_payload(
    payload: Mapping[str, object],
    *,
    expected_tenant_id: str,
    registered_secrets: Sequence[str],
    depth: int = 0,
    key_strings: list[str] | None = None,
    value_strings: list[str] | None = None,
) -> Mapping[str, object]:
    if depth > 12:
        raise ValueError("Break-glass action_payload exceeds max nesting depth 12.")
    if not isinstance(payload, Mapping):
        raise TypeError("action_payload must be a Mapping.")
    k_bucket = [] if key_strings is None else key_strings
    v_bucket = [] if value_strings is None else value_strings
    out: dict[str, object] = {}
    for k, v in payload.items():
        if not isinstance(k, str) or not k or len(k) > 128:
            raise ValueError("Payload keys must be non-empty strings <= 128 chars.")
        if k in _FORBIDDEN_KEYS or (k.startswith("__") and k.endswith("__")):
            raise ValueError(f"Forbidden payload key: {k!r}")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F or unicodedata.category(ch) == "Cf" for ch in k):
            raise ThresholdCustodyError("Control or BiDi format characters forbidden in break-glass payload keys.")
        k.encode("utf-8")
        k_bucket.append(k)

        norm_k = _NON_ALNUM_RE.sub("", k.lower())
        if norm_k in _TENANT_KEY_ALIASES:
            if not isinstance(v, str) or not hmac.compare_digest(
                v.encode("utf-8"),
                expected_tenant_id.encode("utf-8"),
            ):
                raise ThresholdCustodyError(
                    f"Cross-tenant or non-string tenant alias bleed in break-glass field '{k}'."
                )

        out[k] = _freeze_payload_node(
            v,
            expected_tenant_id=expected_tenant_id,
            registered_secrets=registered_secrets,
            depth=depth + 1,
            k_bucket=k_bucket,
            v_bucket=v_bucket,
        )

    if depth == 0:
        _scan_string_buckets(
            (v_bucket, k_bucket, k_bucket + v_bucket),
            registered_secrets=registered_secrets,
        )

    return MappingProxyType(out)


def _freeze_payload_node(
    val: object,
    *,
    expected_tenant_id: str,
    registered_secrets: Sequence[str],
    depth: int,
    k_bucket: list[str],
    v_bucket: list[str],
) -> object:
    if depth > 12:
        raise ValueError("Break-glass action_payload exceeds max nesting depth 12.")
    if val is None or isinstance(val, (bool, int)):
        return val
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError("Non-finite float forbidden in break-glass action_payload.")
        return val
    if isinstance(val, str):
        if "\x00" in val or len(val) > 2048:
            raise ValueError("Payload string contains NUL or exceeds 2048 chars.")
        val.encode("utf-8")
        if any(unicodedata.category(ch) == "Cf" for ch in val):
            raise ThresholdCustodyError("Unicode format/BiDi control characters forbidden in break-glass payload.")
        poison = _detect_prompt_poisoning(val)
        if poison is not None:
            raise ThresholdCustodyError(f"Prompt poisoning blocked in break-glass payload ({poison}).")
        v_bucket.append(val)
        return val
    if isinstance(val, Mapping):
        return _canonicalize_and_scan_action_payload(
            val,
            expected_tenant_id=expected_tenant_id,
            registered_secrets=registered_secrets,
            depth=depth,
            key_strings=k_bucket,
            value_strings=v_bucket,
        )
    if isinstance(val, (list, tuple)):
        if len(val) > 128:
            raise ValueError("Payload list exceeds 128 items.")
        return tuple(
            _freeze_payload_node(
                item,
                expected_tenant_id=expected_tenant_id,
                registered_secrets=registered_secrets,
                depth=depth + 1,
                k_bucket=k_bucket,
                v_bucket=v_bucket,
            )
            for item in val
        )
    raise TypeError(f"Unsupported type in break-glass payload: {type(val).__name__}")


def _thaw_for_json(val: object) -> object:
    if isinstance(val, Mapping):
        return {str(k): _thaw_for_json(v) for k, v in val.items()}
    if isinstance(val, (tuple, list)):
        return [_thaw_for_json(v) for v in val]
    return val


def _evaluate_polynomial_mod_p(coeffs: Sequence[int], x: int, prime_p: int = MERSENNE_PRIME_521) -> int:
    """Evaluate `c_0 + c_1*x + ... + c_{k-1}*x^{k-1} mod p` via Horner's rule."""
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % prime_p
    return acc


def _lagrange_interpolate_at_x_mod_p(
    points: Sequence[tuple[int, int]],
    target_x: int = 0,
    prime_p: int = MERSENNE_PRIME_521,
) -> int:
    """Evaluate the unique degree `<= k-1` polynomial through `points` at `target_x` in `GF(p)`."""
    acc = 0
    k = len(points)
    for i in range(k):
        xi, yi = points[i]
        num = 1
        den = 1
        for j in range(k):
            if i == j:
                continue
            xj, _ = points[j]
            if xi == xj:
                raise ThresholdShareTamperError("Duplicate share x-coordinate in Lagrange interpolation.")
            num = (num * (target_x - xj)) % prime_p
            den = (den * (xi - xj)) % prime_p
        inv_den = pow(den, prime_p - 2, prime_p)
        basis_i = (num * inv_den) % prime_p
        acc = (acc + yi * basis_i) % prime_p
    return acc


@dataclass(frozen=True)
class CustodianKeyShare:
    """Individual custodian's Shamir `(x_i, y_i)` share over `GF(2^521 - 1)` + HKDF authenticity MAC."""

    split_id: str
    custody_epoch: int
    threshold_k: int
    total_shares_n: int
    custodian_id: str
    share_x: int
    share_y_hex: str
    share_commitment_sha256: str
    custodian_mac_sha512: str

    def __post_init__(self) -> None:
        _validate_id(self.split_id, "split_id")
        _validate_id(self.custodian_id, "custodian_id")
        if not _is_strict_int(self.custody_epoch) or self.custody_epoch < 1:
            raise ValueError("custody_epoch must be a positive integer.")
        if not _is_strict_int(self.threshold_k) or self.threshold_k < 2 or self.threshold_k > 16:
            raise ValueError("threshold_k must be an integer in [2, 16].")
        if (
            not _is_strict_int(self.total_shares_n)
            or self.total_shares_n < self.threshold_k
            or self.total_shares_n > 16
        ):
            raise ValueError("total_shares_n must be an integer in [threshold_k, 16].")
        if not _is_strict_int(self.share_x) or self.share_x < 1 or self.share_x > self.total_shares_n:
            raise ValueError("share_x must be an integer in [1, total_shares_n].")
        if not _is_hex_len(self.share_y_hex, SHARE_HEX_LEN):
            raise ValueError(f"share_y_hex must be {SHARE_HEX_LEN} lowercase hex chars.")
        if int(self.share_y_hex, 16) >= MERSENNE_PRIME_521:
            raise ValueError("share_y_hex integer value exceeds GF(2^521 - 1) field modulus.")
        if not _is_hex_len(self.share_commitment_sha256, 64):
            raise ValueError("share_commitment_sha256 must be 64 lowercase hex chars.")
        if not _is_hex_len(self.custodian_mac_sha512, 128):
            raise ValueError("custodian_mac_sha512 must be 128 lowercase hex chars.")


@dataclass(frozen=True)
class ThresholdSplitManifest:
    """Public/sealed ceremony manifest pinning share commitments and secret verifier WITHOUT storing any share `y_i`."""

    split_id: str
    tenant_id: str
    custody_epoch: int
    threshold_k: int
    total_shares_n: int
    custodian_ids: tuple[str, ...]
    share_commitments: Mapping[int, str]
    secret_verifier_sha512: str
    audit_seq: int
    sealed_manifest: str


@dataclass(frozen=True)
class BreakGlassAuthorizationReceipt:
    """Zero-exposure single-use capability receipt issued by reconstructing a `(k, n)` Shamir quorum."""

    split_id: str
    tenant_id: str
    custody_epoch: int
    action_name: str
    action_payload_sha256: str
    participating_custodians: tuple[str, ...]
    derived_break_glass_proof_sha256: str
    expires_at_ms: int
    audit_seq: int
    sealed_break_glass_receipt: str


class ThresholdCustodyCeremonyBroker:
    """Manages `(k, n)` Shamir key-splitting, custodian revocation/epochs, and zero-exposure break-glass proofs."""

    MAX_CUSTODIANS = 128
    MAX_ACTIVE_SPLITS = 2_048
    MAX_CONSUMED_RECEIPTS = 4_096
    MAX_BREAK_GLASS_TTL_SECONDS = 300

    def __init__(
        self,
        *,
        custody_root_secret: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(custody_root_secret, (bytes, bytearray)) or len(custody_root_secret) < 64:
            raise ValueError("custody_root_secret must be at least 64 random bytes.")
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine.")
        if not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield.")
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if not callable(clock):
            raise TypeError("clock must be callable.")

        self._root_secret = bytes(custody_root_secret)
        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._clock = clock

        self._lock = threading.Lock()
        self._last_now_ms: int = 0
        self._epoch: int = 1
        self._min_valid_epoch: int = 1
        self._registered_custodians: dict[str, str] = {}
        self._revoked_lower_custodians: set[str] = set()
        # (tenant_id, split_id) -> audit_seq of active split (blocks duplicate/superseded split_ids)
        self._active_splits: dict[tuple[str, str], int] = {}
        self._registered_secrets: set[str] = set()
        self._consumed_receipt_seqs: set[int] = set()
        self._evicted_receipt_seq_watermark: int = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        """Register a runtime secret so it can never be embedded in break-glass action payloads."""
        if not isinstance(secret_value, str) or len(secret_value) < 6 or "\x00" in secret_value:
            raise ValueError("secret_value must be a non-NUL string of >= 6 chars.")
        secret_value.encode("utf-8")
        with self._lock:
            self._registered_secrets.add(secret_value)

    @property
    def current_epoch(self) -> int:
        with self._lock:
            return self._epoch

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
            raise KeyLifecycleError("ThresholdCustodyCeremonyBroker requires an ACTIVE key in CryptoAgileKeyRing.")

    def _derive_custodian_subkey(self, canonical_lower_id: str, epoch: int) -> bytes:
        salt = f"vsk-shamir-custodian-v1|epoch:{epoch}".encode("ascii")
        prk = hmac.new(salt, self._root_secret, hashlib.sha512).digest()
        info = f"custodian:{len(canonical_lower_id)}:{canonical_lower_id}".encode("utf-8") + b"\x01"
        return hmac.new(prk, info, hashlib.sha512).digest()

    def _derive_commitment_salt(self, split_id: str, tenant_id: str, epoch: int) -> bytes:
        salt = f"vsk-shamir-commit-salt-v1|{tenant_id}|{split_id}|epoch:{epoch}".encode("utf-8")
        return hmac.new(salt, self._root_secret, hashlib.sha512).digest()[:32]

    @staticmethod
    def _compute_share_commitment(
        *,
        commit_salt_32: bytes,
        split_id: str,
        epoch: int,
        canonical_lower_id: str,
        share_x: int,
        share_y_hex: str,
    ) -> str:
        framed = (
            f"shamir-commit-v1|{split_id}|{epoch}|{canonical_lower_id}|{share_x}|{share_y_hex}"
        ).encode("utf-8")
        return hmac.new(commit_salt_32, framed, hashlib.sha256).hexdigest()

    @staticmethod
    def _compute_custodian_share_mac(
        *,
        custodian_subkey: bytes,
        split_id: str,
        epoch: int,
        threshold_k: int,
        total_shares_n: int,
        canonical_lower_id: str,
        share_x: int,
        share_y_hex: str,
        share_commitment_sha256: str,
    ) -> str:
        fields = (
            "shamir-mac-v1",
            split_id,
            str(epoch),
            str(threshold_k),
            str(total_shares_n),
            canonical_lower_id,
            str(share_x),
            share_y_hex,
            share_commitment_sha256,
        )
        framed = "|".join(f"{len(f)}:{f}" for f in fields).encode("utf-8")
        return hmac.new(custodian_subkey, framed, hashlib.sha512).hexdigest()

    @staticmethod
    def _compute_secret_verifier_sha512(split_id: str, tenant_id: str, epoch: int, secret_32: bytes) -> str:
        ctx = f"vsk-shamir-root-verifier-v1|{split_id}|{tenant_id}|epoch:{epoch}".encode("utf-8")
        return hmac.new(secret_32, ctx, hashlib.sha512).hexdigest()

    def register_custodian(self, custodian_id: str) -> None:
        """Register a named human/HSM custodian with anti-Sybil case-folding."""
        _validate_id(custodian_id, "custodian_id")
        folded = custodian_id.lower()
        with self._lock:
            if folded in self._revoked_lower_custodians:
                raise ThresholdCustodyError(f"Custodian '{custodian_id}' is permanently revoked.")
            existing = self._registered_custodians.get(folded)
            if existing is not None:
                if existing != custodian_id:
                    raise ThresholdCustodyError(
                        f"Case-variant Sybil custodian ID '{custodian_id}' collides with '{existing}'."
                    )
                return
            if (len(self._registered_custodians) + len(self._revoked_lower_custodians)) >= self.MAX_CUSTODIANS:
                raise ThresholdCustodyError(f"Maximum tracked custodians ({self.MAX_CUSTODIANS}) reached.")
            self._registered_custodians[folded] = custodian_id

    def revoke_custodian(self, custodian_id: str) -> None:
        """Permanently revoke a registered custodian so their shares are rejected in all ceremonies."""
        _validate_id(custodian_id, "custodian_id")
        folded = custodian_id.lower()
        with self._lock:
            if folded in self._revoked_lower_custodians:
                return
            if folded not in self._registered_custodians:
                raise ThresholdCustodyError(f"Cannot revoke unknown unregistered custodian '{custodian_id}'.")
            self._revoked_lower_custodians.add(folded)
            self._registered_custodians.pop(folded, None)
        self._audit.append(
            tenant_id="system-threshold-custody",
            actor=custodian_id,
            action="THRESHOLD_CUSTODIAN_REVOKED",
            details={"custodian_id": custodian_id},
        )

    def rotate_custody_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        """Advance custody epoch and optionally invalidate all historical Shamir splits and shares."""
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        with self._lock:
            self._epoch += 1
            if invalidate_previous_epochs:
                self._min_valid_epoch = self._epoch
                self._active_splits.clear()
            new_ep = self._epoch
        self._audit.append(
            tenant_id="system-threshold-custody",
            actor="threshold-custody-broker",
            action="THRESHOLD_CUSTODY_EPOCH_ROTATED",
            details={
                "custody_epoch": new_ep,
                "invalidate_previous_epochs": invalidate_previous_epochs,
            },
        )
        return new_ep

    def create_threshold_split(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        split_id: str,
        custodian_ids: Sequence[str],
        threshold_k: int,
        supersede_existing: bool = False,
        required_scope: str = "custody:split",
    ) -> tuple[ThresholdSplitManifest, tuple[CustodianKeyShare, ...]]:
        """Mint a fresh 256-bit break-glass secret, split it via `(k, n)` Shamir over `GF(2^521 - 1)`, and discard it."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(split_id, "split_id")
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(supersede_existing, bool):
            raise TypeError("supersede_existing must be a bool.")
        if not isinstance(custodian_ids, Sequence) or isinstance(custodian_ids, (str, bytes)):
            raise TypeError("custodian_ids must be a Sequence of custodian ID strings.")

        n = len(custodian_ids)
        if not _is_strict_int(threshold_k) or threshold_k < 2 or threshold_k > 16:
            raise ValueError("threshold_k must be an integer in [2, 16].")
        if n < threshold_k or n > 16:
            raise ValueError("len(custodian_ids) must be in [threshold_k, 16].")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        split_key = (claims.tenant_id, split_id)
        validated_custodians: list[tuple[str, str]] = []
        seen_folded: set[str] = set()
        with self._lock:
            if split_key in self._active_splits and not supersede_existing:
                raise ThresholdCustodyError(
                    f"Threshold split '{split_id}' already exists for tenant '{claims.tenant_id}'; "
                    f"pass supersede_existing=True or use a new split_id."
                )
            if split_key not in self._active_splits and len(self._active_splits) >= self.MAX_ACTIVE_SPLITS:
                raise ThresholdCustodyError(f"Maximum active threshold splits ({self.MAX_ACTIVE_SPLITS}) reached.")
            epoch = self._epoch
            for cid in custodian_ids:
                _validate_id(cid, "custodian_ids item")
                folded = cid.lower()
                if folded in seen_folded:
                    raise ThresholdCustodyError(f"Duplicate or case-colliding custodian '{cid}' in split.")
                if folded in self._revoked_lower_custodians:
                    raise ThresholdCustodyError(f"Revoked custodian '{cid}' cannot receive a threshold share.")
                if self._registered_custodians.get(folded) != cid:
                    raise ThresholdCustodyError(f"Unregistered custodian '{cid}' in threshold split.")
                seen_folded.add(folded)
                validated_custodians.append((folded, cid))

        secret_buf = bytearray(secrets.token_bytes(32))
        try:
            secret_int = int.from_bytes(secret_buf, "big")
            coeffs: list[int] = [secret_int]
            for deg in range(1, threshold_k):
                if deg == threshold_k - 1:
                    c = secrets.randbelow(MERSENNE_PRIME_521 - 1) + 1
                else:
                    c = secrets.randbelow(MERSENNE_PRIME_521)
                coeffs.append(c)

            verifier_sha512 = self._compute_secret_verifier_sha512(
                split_id=split_id,
                tenant_id=claims.tenant_id,
                epoch=epoch,
                secret_32=bytes(secret_buf),
            )
            secret_int = 0
        finally:
            for idx in range(len(secret_buf)):
                secret_buf[idx] = 0

        commit_salt = self._derive_commitment_salt(split_id, claims.tenant_id, epoch)
        shares: list[CustodianKeyShare] = []
        commitments_by_x: dict[int, str] = {}

        for idx, (folded, orig_cid) in enumerate(validated_custodians, start=1):
            yi = _evaluate_polynomial_mod_p(coeffs, idx, MERSENNE_PRIME_521)
            yi_hex = yi.to_bytes(66, "big").hex()
            commit_hex = self._compute_share_commitment(
                commit_salt_32=commit_salt,
                split_id=split_id,
                epoch=epoch,
                canonical_lower_id=folded,
                share_x=idx,
                share_y_hex=yi_hex,
            )
            subkey = self._derive_custodian_subkey(folded, epoch)
            mac_hex = self._compute_custodian_share_mac(
                custodian_subkey=subkey,
                split_id=split_id,
                epoch=epoch,
                threshold_k=threshold_k,
                total_shares_n=n,
                canonical_lower_id=folded,
                share_x=idx,
                share_y_hex=yi_hex,
                share_commitment_sha256=commit_hex,
            )
            commitments_by_x[idx] = commit_hex
            shares.append(
                CustodianKeyShare(
                    split_id=split_id,
                    custody_epoch=epoch,
                    threshold_k=threshold_k,
                    total_shares_n=n,
                    custodian_id=orig_cid,
                    share_x=idx,
                    share_y_hex=yi_hex,
                    share_commitment_sha256=commit_hex,
                    custodian_mac_sha512=mac_hex,
                )
            )

        for c_i in range(len(coeffs)):
            coeffs[c_i] = 0

        orig_cust_tuple = tuple(orig for _, orig in validated_custodians)
        with self._lock:
            if split_key in self._active_splits and not supersede_existing:
                raise ThresholdCustodyError(f"Concurrent duplicate threshold split '{split_id}' blocked.")
            entry = self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="THRESHOLD_SHAMIR_SPLIT_CREATED",
                details={
                    "custodians": list(orig_cust_tuple),
                    "custody_epoch": epoch,
                    "split_id": split_id,
                    "threshold_k": threshold_k,
                    "total_shares_n": n,
                },
            )
            self._active_splits[split_key] = entry.seq

        manifest_doc = {
            "audit_entry_hash": entry.entry_hash,
            "audit_seq": entry.seq,
            "custodian_ids": list(orig_cust_tuple),
            "custody_epoch": epoch,
            "secret_verifier_sha512": verifier_sha512,
            "share_commitments": {str(k): v for k, v in sorted(commitments_by_x.items())},
            "split_id": split_id,
            "tenant_id": claims.tenant_id,
            "threshold_k": threshold_k,
            "total_shares_n": n,
        }
        sealed_manifest = self._keyring.seal(
            payload=json.dumps(manifest_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            purpose=THRESHOLD_MANIFEST_PURPOSE,
        )
        manifest = ThresholdSplitManifest(
            split_id=split_id,
            tenant_id=claims.tenant_id,
            custody_epoch=epoch,
            threshold_k=threshold_k,
            total_shares_n=n,
            custodian_ids=orig_cust_tuple,
            share_commitments=MappingProxyType(dict(commitments_by_x)),
            secret_verifier_sha512=verifier_sha512,
            audit_seq=entry.seq,
            sealed_manifest=sealed_manifest,
        )
        return manifest, tuple(shares)

    def verify_points_on_degree_k_minus_1_polynomial(
        self,
        points: Sequence[tuple[int, int]],
        threshold_k: int,
    ) -> int:
        """Verify all `>= k` `(x_i, y_i)` points lie on ONE unique degree `< k` polynomial and return `f(0)`."""
        if not _is_strict_int(threshold_k) or threshold_k < 2 or len(points) < threshold_k:
            raise ThresholdQuorumInsufficientError("Insufficient points for Shamir threshold reconstruction.")
        base_k = points[:threshold_k]
        secret_at_zero = _lagrange_interpolate_at_x_mod_p(base_k, 0, MERSENNE_PRIME_521)
        for x_extra, y_extra in points[threshold_k:]:
            expected_y = _lagrange_interpolate_at_x_mod_p(base_k, x_extra, MERSENNE_PRIME_521)
            if expected_y != (y_extra % MERSENNE_PRIME_521):
                raise ThresholdShareTamperError(
                    f"Inconsistent Shamir polynomial evaluation at extra share x={x_extra}!"
                )
        return secret_at_zero

    def reconstruct_and_authorize_break_glass(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        sealed_manifest: str,
        submitted_shares: Sequence[CustodianKeyShare],
        action_name: str,
        action_payload: Mapping[str, object],
        ttl_seconds: int = 120,
        allow_during_kill_switch: bool = False,
        required_scope: str = "custody:reconstruct",
    ) -> BreakGlassAuthorizationReceipt:
        """Verify ledger-anchored manifest & `>= k` shares, reconstruct Shamir secret ephemerally, and mint receipt."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(action_name, "action_name")
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(allow_during_kill_switch, bool):
            raise TypeError("allow_during_kill_switch must be a bool.")
        if not _is_strict_int(ttl_seconds) or ttl_seconds < 1 or ttl_seconds > self.MAX_BREAK_GLASS_TTL_SECONDS:
            raise ValueError(f"ttl_seconds must be an integer in [1, {self.MAX_BREAK_GLASS_TTL_SECONDS}].")
        if not isinstance(submitted_shares, Sequence) or isinstance(submitted_shares, (str, bytes)):
            raise TypeError("submitted_shares must be a Sequence of CustodianKeyShare.")
        for sh in submitted_shares:
            if not isinstance(sh, CustodianKeyShare):
                raise TypeError("All submitted_shares items must be CustodianKeyShare instances.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        kill_switch_active = self._shield.is_kill_switch_active(claims.tenant_id)
        if kill_switch_active and not allow_during_kill_switch:
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)

        frozen_payload = _canonicalize_and_scan_action_payload(
            action_payload,
            expected_tenant_id=claims.tenant_id,
            registered_secrets=secrets_snap,
        )
        payload_sha256 = hashlib.sha256(
            json.dumps(_thaw_for_json(frozen_payload), separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
                "utf-8"
            )
        ).hexdigest()

        # 1. Authenticate sealed_manifest AND cross-verify against live TamperEvidentAuditLog!
        if not isinstance(sealed_manifest, str) or not sealed_manifest:
            raise ThresholdCustodyError("sealed_manifest must be a non-empty string.")
        try:
            raw_m = self._keyring.open(envelope=sealed_manifest, expected_purpose=THRESHOLD_MANIFEST_PURPOSE)
            text_m = raw_m.decode("utf-8")
            _precheck_json_nesting_depth(text_m, 10)
            m_doc = json.loads(text_m, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise ThresholdCustodyError(f"ThresholdSplitManifest cryptographic check failed: {exc}") from exc

        if not isinstance(m_doc, dict):
            raise ThresholdCustodyError("Malformed ThresholdSplitManifest payload.")
        if not hmac.compare_digest(str(m_doc.get("tenant_id", "")).encode("utf-8"), claims.tenant_id.encode("utf-8")):
            raise ThresholdCustodyError("ThresholdSplitManifest tenant_id mismatch.")

        split_id = str(m_doc.get("split_id", ""))
        m_epoch = m_doc.get("custody_epoch")
        m_seq = m_doc.get("audit_seq")
        m_entry_hash = m_doc.get("audit_entry_hash")
        k = m_doc.get("threshold_k")
        n = m_doc.get("total_shares_n")
        m_custodians = m_doc.get("custodian_ids")
        m_commitments = m_doc.get("share_commitments")
        m_verifier = str(m_doc.get("secret_verifier_sha512", ""))
        if (
            not _ID_RE.match(split_id)
            or not _is_strict_int(m_epoch)
            or not _is_strict_int(m_seq)
            or int(m_seq) <= 0
            or not _is_hex_len(m_entry_hash, 64)
            or not _is_strict_int(k)
            or not _is_strict_int(n)
            or not isinstance(m_custodians, list)
            or len(m_custodians) != int(n)
            or not isinstance(m_commitments, dict)
            or not _is_hex_len(m_verifier, 128)
        ):
            raise ThresholdCustodyError("Corrupted fields inside ThresholdSplitManifest.")

        epoch_int = int(m_epoch)
        seq_int = int(m_seq)
        k_int = int(k)
        n_int = int(n)

        # Verify manifest audit_seq & audit_entry_hash against live ledger (blocks cross-ledger/empty-ledger replay!)
        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise ThresholdCustodyError(f"Audit chain integrity failed during manifest check: {exc}") from exc
        if seq_int > len(entries):
            raise ThresholdCustodyError("ThresholdSplitManifest audit_seq does not exist in live audit ledger.")
        m_ledger_entry = entries[seq_int - 1]
        if (
            m_ledger_entry.action != "THRESHOLD_SHAMIR_SPLIT_CREATED"
            or not hmac.compare_digest(m_ledger_entry.tenant_id.encode("utf-8"), claims.tenant_id.encode("utf-8"))
            or not hmac.compare_digest(m_ledger_entry.entry_hash.encode("ascii"), str(m_entry_hash).encode("ascii"))
        ):
            raise ThresholdCustodyError("ThresholdSplitManifest failed live audit ledger anchoring check!")

        try:
            _precheck_json_nesting_depth(m_ledger_entry.details_json, 10)
            m_details = json.loads(m_ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ValueError, json.JSONDecodeError) as exc:
            raise ThresholdCustodyError(f"Corrupted audit details_json for threshold split: {exc}") from exc
        if (
            not isinstance(m_details, dict)
            or m_details.get("split_id") != split_id
            or m_details.get("custody_epoch") != epoch_int
            or m_details.get("threshold_k") != k_int
            or m_details.get("total_shares_n") != n_int
        ):
            raise ThresholdCustodyError("ThresholdSplitManifest claims diverge from live audit ledger details!")

        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if epoch_int < self._min_valid_epoch or epoch_int > self._epoch:
                raise ThresholdCustodyError(
                    f"Split custody_epoch={epoch_int} is invalidated (valid range [{self._min_valid_epoch}, {self._epoch}])."
                )
            active_seq = self._active_splits.get((claims.tenant_id, split_id))
            if active_seq is not None and active_seq != seq_int:
                raise ThresholdCustodyError(
                    f"ThresholdSplitManifest for '{split_id}' (seq={seq_int}) was superseded by seq={active_seq}!"
                )
            revoked_snap = set(self._revoked_lower_custodians)
            registered_snap = dict(self._registered_custodians)

        if len(submitted_shares) < k_int:
            raise ThresholdQuorumInsufficientError(
                f"Break-glass ceremony requires at least k={k_int} shares; got {len(submitted_shares)}."
            )

        commit_salt = self._derive_commitment_salt(split_id, claims.tenant_id, epoch_int)
        verified_points: list[tuple[int, int]] = []
        participating: list[str] = []
        seen_folded: set[str] = set()
        seen_x: set[int] = set()

        # 2. Authenticate EVERY submitted share BEFORE Lagrange interpolation!
        for sh in submitted_shares:
            if (
                sh.split_id != split_id
                or sh.custody_epoch != epoch_int
                or sh.threshold_k != k_int
                or sh.total_shares_n != n_int
            ):
                raise ThresholdShareTamperError(f"Share from '{sh.custodian_id}' belongs to a different split or epoch.")

            folded = sh.custodian_id.lower()
            if folded in seen_folded or sh.share_x in seen_x:
                raise ThresholdShareTamperError(f"Duplicate share or custodian '{sh.custodian_id}' submitted.")
            if folded in revoked_snap or registered_snap.get(folded) != sh.custodian_id:
                raise ThresholdCustodyError(f"Custodian '{sh.custodian_id}' is revoked or unregistered.")
            if m_custodians[sh.share_x - 1] != sh.custodian_id:
                raise ThresholdShareTamperError(
                    f"Share x={sh.share_x} custodian '{sh.custodian_id}' does not match manifest index assignment."
                )

            pinned_commit = str(m_commitments.get(str(sh.share_x), ""))
            recomputed_commit = self._compute_share_commitment(
                commit_salt_32=commit_salt,
                split_id=split_id,
                epoch=epoch_int,
                canonical_lower_id=folded,
                share_x=sh.share_x,
                share_y_hex=sh.share_y_hex,
            )
            if not hmac.compare_digest(
                pinned_commit.encode("ascii"),
                recomputed_commit.encode("ascii"),
            ) or not hmac.compare_digest(
                sh.share_commitment_sha256.encode("ascii"),
                recomputed_commit.encode("ascii"),
            ):
                raise ThresholdShareTamperError(
                    f"Byzantine share poisoning detected: share_y from '{sh.custodian_id}' failed manifest commitment!"
                )

            subkey = self._derive_custodian_subkey(folded, epoch_int)
            expected_mac = self._compute_custodian_share_mac(
                custodian_subkey=subkey,
                split_id=split_id,
                epoch=epoch_int,
                threshold_k=k_int,
                total_shares_n=n_int,
                canonical_lower_id=folded,
                share_x=sh.share_x,
                share_y_hex=sh.share_y_hex,
                share_commitment_sha256=recomputed_commit,
            )
            if not hmac.compare_digest(sh.custodian_mac_sha512.encode("ascii"), expected_mac.encode("ascii")):
                raise ThresholdShareTamperError(f"Share from '{sh.custodian_id}' failed HKDF-SHA512 MAC check.")

            seen_folded.add(folded)
            seen_x.add(sh.share_x)
            verified_points.append((sh.share_x, int(sh.share_y_hex, 16)))
            participating.append(sh.custodian_id)

        if len(verified_points) < k_int:
            raise ThresholdQuorumInsufficientError(f"Insufficient valid shares ({len(verified_points)} < {k_int}).")

        # 3. Reconstruct secret at x = 0 AND verify EVERY extra (> k) point lies on the exact degree < k polynomial!
        rec_int = self.verify_points_on_degree_k_minus_1_polynomial(verified_points, k_int)
        if rec_int < 0 or rec_int >= (1 << 256):
            raise ThresholdShareTamperError("Reconstructed field element out of 256-bit secret domain.")

        rec_buf = bytearray(rec_int.to_bytes(32, "big"))
        rec_int = 0
        try:
            computed_verifier = self._compute_secret_verifier_sha512(
                split_id=split_id,
                tenant_id=claims.tenant_id,
                epoch=epoch_int,
                secret_32=bytes(rec_buf),
            )
            if not hmac.compare_digest(computed_verifier.encode("ascii"), m_verifier.encode("ascii")):
                raise ThresholdShareTamperError("Reconstructed secret failed manifest HKDF-SHA512 verifier!")

            # Note: derived proof depends ONLY on split/tenant/epoch/action/payload (NOT subset of custodians!)
            # so ALL C(n, k) honest k-subsets derive the EXACT SAME deterministic cryptographic proof digest!
            participating_sorted = tuple(sorted(participating))
            action_bind = (
                f"vsk-break-glass-derive-v1|{split_id}|{claims.tenant_id}|{epoch_int}|"
                f"{action_name}|{payload_sha256}"
            ).encode("utf-8")
            derived_proof_sha256 = hmac.new(bytes(rec_buf), action_bind, hashlib.sha256).hexdigest()
        finally:
            for b_i in range(len(rec_buf)):
                rec_buf[b_i] = 0

        token_exp_ms = int(claims.expires_at) * 1000
        expires_at_ms = min(now_ms + (ttl_seconds * 1000), token_exp_ms)
        if expires_at_ms <= now_ms:
            raise ThresholdCustodyError("Caller capability token expired during break-glass ceremony.")

        entry = self._audit.append(
            tenant_id=claims.tenant_id,
            actor=claims.subject,
            action="THRESHOLD_BREAK_GLASS_AUTHORIZED",
            details={
                "action_name": action_name,
                "action_payload_sha256": payload_sha256,
                "custody_epoch": epoch_int,
                "kill_switch_override": bool(allow_during_kill_switch),
                "participating_custodians": list(participating_sorted),
                "split_id": split_id,
                "threshold_k": k_int,
            },
        )

        receipt_doc = {
            "action_name": action_name,
            "action_payload_sha256": payload_sha256,
            "actor_subject": claims.subject,
            "audit_entry_hash": entry.entry_hash,
            "audit_seq": entry.seq,
            "custody_epoch": epoch_int,
            "derived_break_glass_proof_sha256": derived_proof_sha256,
            "expires_at_ms": expires_at_ms,
            "kill_switch_override": bool(allow_during_kill_switch),
            "participating_custodians": list(participating_sorted),
            "split_id": split_id,
            "tenant_id": claims.tenant_id,
            "threshold_k": k_int,
        }
        sealed_receipt = self._keyring.seal(
            payload=json.dumps(receipt_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            purpose=BREAK_GLASS_RECEIPT_PURPOSE,
        )
        return BreakGlassAuthorizationReceipt(
            split_id=split_id,
            tenant_id=claims.tenant_id,
            custody_epoch=epoch_int,
            action_name=action_name,
            action_payload_sha256=payload_sha256,
            participating_custodians=participating_sorted,
            derived_break_glass_proof_sha256=derived_proof_sha256,
            expires_at_ms=expires_at_ms,
            audit_seq=entry.seq,
            sealed_break_glass_receipt=sealed_receipt,
        )

    def verify_break_glass_receipt(
        self,
        *,
        sealed_break_glass_receipt: str,
        expected_tenant_id: str,
        expected_action_name: str,
        expected_action_payload: Mapping[str, object],
        expected_split_id: str | None = None,
        min_threshold_k: int = 2,
        allow_during_kill_switch: bool = False,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify live custodian status, epoch, payload digest, TTL, ledger details, and single-use consumption."""
        if not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
            raise BreakGlassReceiptError("sealed_break_glass_receipt must be a non-empty string.")
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(expected_action_name, "expected_action_name")
        if not _is_strict_int(min_threshold_k) or min_threshold_k < 2:
            raise ValueError("min_threshold_k must be an integer >= 2.")
        if not isinstance(allow_during_kill_switch, bool) or not isinstance(consume_once, bool):
            raise TypeError("allow_during_kill_switch and consume_once must be bools.")

        kill_switch_active = self._shield.is_kill_switch_active(expected_tenant_id)
        if kill_switch_active and not allow_during_kill_switch:
            raise BreakGlassReceiptError(f"Kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw = self._keyring.open(
                envelope=sealed_break_glass_receipt,
                expected_purpose=BREAK_GLASS_RECEIPT_PURPOSE,
            )
            text = raw.decode("utf-8")
            _precheck_json_nesting_depth(text, 10)
            doc = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise BreakGlassReceiptError(f"Break-glass receipt envelope check failed: {exc}") from exc

        if not isinstance(doc, dict):
            raise BreakGlassReceiptError("Malformed break-glass receipt JSON.")
        if kill_switch_active and doc.get("kill_switch_override") is not True:
            raise BreakGlassReceiptError(
                "Receipt was not minted with kill_switch_override=True and cannot authorize during active kill-switch."
            )
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise BreakGlassReceiptError("Break-glass receipt tenant_id mismatch.")
        if not hmac.compare_digest(
            str(doc.get("action_name", "")).encode("utf-8"),
            expected_action_name.encode("utf-8"),
        ):
            raise BreakGlassReceiptError("Break-glass receipt action_name mismatch.")
        if expected_split_id is not None and not hmac.compare_digest(
            str(doc.get("split_id", "")).encode("utf-8"),
            expected_split_id.encode("utf-8"),
        ):
            raise BreakGlassReceiptError("Break-glass receipt split_id mismatch.")

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
        frozen_payload = _canonicalize_and_scan_action_payload(
            expected_action_payload,
            expected_tenant_id=expected_tenant_id,
            registered_secrets=secrets_snap,
        )
        expected_payload_sha = hashlib.sha256(
            json.dumps(_thaw_for_json(frozen_payload), separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
                "utf-8"
            )
        ).hexdigest()
        if not hmac.compare_digest(
            str(doc.get("action_payload_sha256", "")).encode("ascii"),
            expected_payload_sha.encode("ascii"),
        ):
            raise BreakGlassReceiptError("Break-glass receipt action_payload_sha256 mismatch!")

        r_k = doc.get("threshold_k")
        r_epoch = doc.get("custody_epoch")
        r_exp = doc.get("expires_at_ms")
        r_seq = doc.get("audit_seq")
        r_hash = doc.get("audit_entry_hash")
        r_custs = doc.get("participating_custodians")
        if (
            not _is_strict_int(r_k)
            or int(r_k) < min_threshold_k
            or not _is_strict_int(r_epoch)
            or not _is_strict_int(r_exp)
            or not _is_strict_int(r_seq)
            or int(r_seq) <= 0
            or not _is_hex_len(r_hash, 64)
            or not isinstance(r_custs, list)
            or len(r_custs) < int(r_k)
        ):
            raise BreakGlassReceiptError("Invalid or under-threshold fields inside break-glass receipt.")

        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if now_ms >= int(r_exp):
                raise BreakGlassReceiptError("Break-glass receipt has expired.")
            if int(r_epoch) < self._min_valid_epoch or int(r_epoch) > self._epoch:
                raise BreakGlassReceiptError("Break-glass receipt custody_epoch was rotated/invalidated.")
            still_valid = [
                c for c in r_custs
                if isinstance(c, str)
                and c.lower() not in self._revoked_lower_custodians
                and self._registered_custodians.get(c.lower()) == c
            ]
            if len(still_valid) < max(int(r_k), min_threshold_k):
                raise BreakGlassReceiptError(
                    "Post-ceremony custodian revocation dropped break-glass quorum below threshold!"
                )

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise BreakGlassReceiptError(f"Audit chain integrity failed during break-glass check: {exc}") from exc
        if int(r_seq) > len(entries):
            raise BreakGlassReceiptError("Break-glass receipt audit_seq exceeds audit ledger length.")
        ledger_entry = entries[int(r_seq) - 1]
        if (
            ledger_entry.action != "THRESHOLD_BREAK_GLASS_AUTHORIZED"
            or not hmac.compare_digest(ledger_entry.tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8"))
            or not hmac.compare_digest(ledger_entry.entry_hash.encode("ascii"), str(r_hash).encode("ascii"))
        ):
            raise BreakGlassReceiptError("Break-glass receipt audit_entry_hash/tenant mismatch against ledger.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 10)
            details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ValueError, json.JSONDecodeError) as exc:
            raise BreakGlassReceiptError(f"Corrupted break-glass audit details_json: {exc}") from exc

        if (
            not isinstance(details, dict)
            or details.get("split_id") != doc.get("split_id")
            or details.get("action_name") != expected_action_name
            or details.get("action_payload_sha256") != expected_payload_sha
            or details.get("custody_epoch") != int(r_epoch)
            or details.get("threshold_k") != int(r_k)
        ):
            raise BreakGlassReceiptError("Break-glass receipt claims diverge from live audit details_json!")

        with self._lock:
            if int(r_seq) <= self._evicted_receipt_seq_watermark or int(r_seq) in self._consumed_receipt_seqs:
                raise BreakGlassReceiptError(f"Replay detected for break-glass receipt at audit_seq={r_seq}.")
            if consume_once:
                self._consumed_receipt_seqs.add(int(r_seq))
                if len(self._consumed_receipt_seqs) > self.MAX_CONSUMED_RECEIPTS:
                    lowest = min(self._consumed_receipt_seqs)
                    self._consumed_receipt_seqs.remove(lowest)
                    self._evicted_receipt_seq_watermark = max(self._evicted_receipt_seq_watermark, lowest)

        return MappingProxyType(doc)
