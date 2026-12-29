"""Crypto-Agile KeyRing, Zero-Downtime Rotation & Anti-Downgrade Envelope Guard.

Isolates symmetric authentication behind a narrow, versioned interface using
standard-library primitives (`hmac`, `hashlib`, RFC 5869 HKDF) so keys and
algorithm suites (e.g., migrating `HMAC-SHA256` -> 256-bit Grover-margin `HMAC-SHA512`)
can rotate with zero downtime while blocking algorithm-downgrade, cross-purpose
replay, and compromised-key reuse.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import re
import threading
from typing import Callable


_KID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_PURPOSE_PATTERN = re.compile(r"^[A-Za-z0-9:_-]{1,64}$")


class CryptoAgilityError(PermissionError):
    """Base error for envelope verification, key lifecycle, or downgrade failures."""


class AlgorithmDowngradeError(CryptoAgilityError):
    """Raised when an envelope uses an algorithm disallowed by current policy."""


class KeyLifecycleError(CryptoAgilityError):
    """Raised when signing/verifying with an unknown, retired, or revoked key."""


class KeyState(str, Enum):
    ACTIVE = "ACTIVE"
    VERIFY_ONLY = "VERIFY_ONLY"
    REVOKED = "REVOKED"


@dataclass(frozen=True)
class _SuiteSpec:
    name: str
    digest_factory: Callable[[], "hashlib._Hash"]
    min_key_bytes: int
    digest_size: int
    strength_rank: int


SUPPORTED_SUITES: dict[str, _SuiteSpec] = {
    "HMAC-SHA256": _SuiteSpec(
        name="HMAC-SHA256",
        digest_factory=hashlib.sha256,
        min_key_bytes=32,
        digest_size=32,
        strength_rank=1,
    ),
    "HMAC-SHA512": _SuiteSpec(
        name="HMAC-SHA512",
        digest_factory=hashlib.sha512,
        min_key_bytes=64,
        digest_size=64,
        strength_rank=2,
    ),
}


def _hkdf_derive_subkey(
    *,
    suite: _SuiteSpec,
    master_key: bytes,
    kid: str,
    purpose: str,
) -> bytes:
    """RFC 5869 HKDF-Extract + single-block HKDF-Expand for strict domain separation."""
    salt = f"verifiable-swarm-kit-hkdf-v1|{suite.name}".encode("ascii")
    prk = hmac.new(salt, master_key, suite.digest_factory).digest()
    info = f"{len(kid)}:{kid}|{len(purpose)}:{purpose}".encode("ascii") + b"\x01"
    okm = hmac.new(prk, info, suite.digest_factory).digest()
    return okm[: suite.digest_size]


def hkdf_extract_and_expand(
    *,
    ikm: bytes,
    salt: bytes,
    info: bytes,
    length: int,
    hash_name: str = "sha512",
) -> bytes:
    """Textbook RFC 5869 §2.2/§2.3 HKDF-Extract + multi-block HKDF-Expand over SHA-256 or SHA-512."""
    if hash_name == "sha512":
        digest_mod = hashlib.sha512
        hash_len = 64
    elif hash_name == "sha256":
        digest_mod = hashlib.sha256
        hash_len = 32
    else:
        raise ValueError("hash_name must be 'sha256' or 'sha512'.")
    if not isinstance(ikm, (bytes, bytearray)) or len(ikm) == 0:
        raise ValueError("ikm must be non-empty bytes.")
    if not isinstance(salt, (bytes, bytearray)):
        raise TypeError("salt must be bytes.")
    if not isinstance(info, (bytes, bytearray)):
        raise TypeError("info must be bytes.")
    if not isinstance(length, int) or isinstance(length, bool) or not (1 <= length <= 255 * hash_len):
        raise ValueError(f"length must be a strict integer in 1..{255 * hash_len}.")

    actual_salt = bytes(salt) if len(salt) > 0 else (b"\x00" * hash_len)
    prk = hmac.new(actual_salt, bytes(ikm), digest_mod).digest()
    info_bytes = bytes(info)
    blocks = (length + hash_len - 1) // hash_len
    okm = bytearray()
    prev = b""
    for counter in range(1, blocks + 1):
        prev = hmac.new(prk, prev + info_bytes + bytes([counter]), digest_mod).digest()
        okm.extend(prev)
    return bytes(okm[:length])


def _validate_kid(kid: object) -> str:
    if not isinstance(kid, str) or not _KID_PATTERN.match(kid):
        raise ValueError("kid must match ^[A-Za-z0-9_-]{1,64}$.")
    return kid


def _validate_purpose(purpose: object) -> str:
    if not isinstance(purpose, str) or not _PURPOSE_PATTERN.match(purpose):
        raise ValueError("purpose must match ^[A-Za-z0-9:_-]{1,64}$.")
    return purpose


@dataclass
class _KeyRecord:
    kid: str
    suite: _SuiteSpec
    master_key: bytes
    state: KeyState


class CryptoAgileKeyRing:
    """Thread-safe versioned key ring with domain separation and anti-downgrade floor.

    Envelope format: `v1.<alg>.<kid>.<b64url_payload>.<b64url_mac>`
    The MAC authenticates length-prefixed `(v1, alg, kid, purpose, b64url_payload)`
    using an RFC 5869 HKDF purpose-bound subkey.
    """

    ENVELOPE_VERSION = "v1"

    def __init__(self, *, minimum_algorithm: str = "HMAC-SHA256") -> None:
        if minimum_algorithm not in SUPPORTED_SUITES:
            raise ValueError(f"Unsupported minimum_algorithm: {minimum_algorithm!r}")
        self._min_suite = SUPPORTED_SUITES[minimum_algorithm]
        self._lock = threading.Lock()
        self._keys: dict[str, _KeyRecord] = {}
        self._active_kid: str | None = None

    @property
    def active_kid(self) -> str | None:
        with self._lock:
            return self._active_kid

    @property
    def minimum_algorithm(self) -> str:
        with self._lock:
            return self._min_suite.name

    def _register_key_atomic(
        self,
        *,
        kid: str,
        key_material: bytes,
        algorithm: str,
        make_active: bool,
    ) -> str | None:
        _validate_kid(kid)
        if not isinstance(make_active, bool):
            raise ValueError("make_active must be a bool.")
        suite = SUPPORTED_SUITES.get(algorithm)
        if suite is None:
            raise ValueError(f"Unsupported algorithm: {algorithm!r}")
        if not isinstance(key_material, (bytes, bytearray)) or len(key_material) < suite.min_key_bytes:
            raise ValueError(f"{algorithm} requires at least {suite.min_key_bytes} random bytes.")

        copied_key = bytes(key_material)
        with self._lock:
            if kid in self._keys:
                raise ValueError(f"Key ID '{kid}' already exists; key IDs are immutable.")
            if suite.strength_rank < self._min_suite.strength_rank:
                raise AlgorithmDowngradeError(
                    f"Cannot register '{algorithm}' below active minimum floor '{self._min_suite.name}'."
                )

            previous_kid = self._active_kid
            state = KeyState.ACTIVE if make_active else KeyState.VERIFY_ONLY
            if make_active and previous_kid is not None:
                prev = self._keys[previous_kid]
                if prev.state == KeyState.ACTIVE:
                    prev.state = KeyState.VERIFY_ONLY

            self._keys[kid] = _KeyRecord(
                kid=kid,
                suite=suite,
                master_key=copied_key,
                state=state,
            )
            if make_active:
                self._active_kid = kid
            return previous_kid

    def add_key(
        self,
        *,
        kid: str,
        key_material: bytes,
        algorithm: str = "HMAC-SHA256",
        make_active: bool = True,
    ) -> None:
        """Register a new key version; optionally promote to ACTIVE and demote prior ACTIVE to VERIFY_ONLY."""
        self._register_key_atomic(
            kid=kid,
            key_material=key_material,
            algorithm=algorithm,
            make_active=make_active,
        )

    def rotate_active_key(
        self,
        *,
        new_kid: str,
        new_key_material: bytes,
        algorithm: str = "HMAC-SHA256",
    ) -> str | None:
        """Atomically promote `new_kid` to ACTIVE and return the exact demoted `previous_kid`."""
        return self._register_key_atomic(
            kid=new_kid,
            key_material=new_key_material,
            algorithm=algorithm,
            make_active=True,
        )

    def revoke_key(self, kid: str) -> None:
        """Permanently revoke a compromised key for both signing and verification."""
        _validate_kid(kid)
        with self._lock:
            rec = self._keys.get(kid)
            if rec is None:
                raise KeyLifecycleError(f"Unknown key ID '{kid}'.")
            rec.state = KeyState.REVOKED
            if self._active_kid == kid:
                self._active_kid = None

    def enforce_minimum_algorithm(self, minimum_algorithm: str) -> None:
        """Raise the anti-downgrade floor (monotonic upward only; cannot weaken floor)."""
        suite = SUPPORTED_SUITES.get(minimum_algorithm)
        if suite is None:
            raise ValueError(f"Unsupported minimum_algorithm: {minimum_algorithm!r}")
        with self._lock:
            if suite.strength_rank < self._min_suite.strength_rank:
                raise AlgorithmDowngradeError(
                    f"Cannot downgrade minimum floor from '{self._min_suite.name}' to '{minimum_algorithm}'."
                )
            if self._active_kid is not None:
                active_rec = self._keys[self._active_kid]
                if active_rec.suite.strength_rank < suite.strength_rank:
                    raise AlgorithmDowngradeError(
                        f"Rotate active key '{self._active_kid}' ({active_rec.suite.name}) to >= '{minimum_algorithm}' before raising floor."
                    )
            self._min_suite = suite

    def key_state(self, kid: str) -> KeyState:
        _validate_kid(kid)
        with self._lock:
            rec = self._keys.get(kid)
            if rec is None:
                raise KeyLifecycleError(f"Unknown key ID '{kid}'.")
            return rec.state

    @staticmethod
    def _signing_input(*, alg: str, kid: str, purpose: str, b64_payload: str) -> bytes:
        parts = ("v1", alg, kid, purpose, b64_payload)
        return "|".join(f"{len(p)}:{p}" for p in parts).encode("ascii")

    def seal(self, *, payload: bytes, purpose: str) -> str:
        """Authenticate `payload` under the current ACTIVE key and domain-separated `purpose`."""
        if not isinstance(payload, (bytes, bytearray)):
            raise TypeError("payload must be bytes.")
        _validate_purpose(purpose)
        payload_copy = bytes(payload)

        with self._lock:
            if self._active_kid is None:
                raise KeyLifecycleError("No ACTIVE key available for sealing.")
            rec = self._keys[self._active_kid]
            if rec.state != KeyState.ACTIVE:
                raise KeyLifecycleError(f"Key '{rec.kid}' is not ACTIVE.")
            if rec.suite.strength_rank < self._min_suite.strength_rank:
                raise AlgorithmDowngradeError(
                    f"Active key algorithm '{rec.suite.name}' is below floor '{self._min_suite.name}'."
                )
            suite = rec.suite
            kid = rec.kid
            master_key = rec.master_key

        b64_payload = base64.urlsafe_b64encode(payload_copy).rstrip(b"=").decode("ascii")
        subkey = _hkdf_derive_subkey(suite=suite, master_key=master_key, kid=kid, purpose=purpose)
        sig_input = self._signing_input(alg=suite.name, kid=kid, purpose=purpose, b64_payload=b64_payload)
        mac = hmac.new(subkey, sig_input, suite.digest_factory).digest()
        b64_mac = base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")
        return f"{self.ENVELOPE_VERSION}.{suite.name}.{kid}.{b64_payload}.{b64_mac}"

    def open(self, *, envelope: str, expected_purpose: str) -> bytes:
        """Verify canonical envelope signature, key state (`ACTIVE` or `VERIFY_ONLY`), purpose, and algorithm floor."""
        try:
            _validate_purpose(expected_purpose)
        except ValueError as exc:
            raise CryptoAgilityError(str(exc)) from exc

        if not isinstance(envelope, str) or not envelope or not envelope.isascii():
            raise CryptoAgilityError("Envelope must be a non-empty ASCII string.")

        segments = envelope.split(".")
        if len(segments) != 5:
            raise CryptoAgilityError("Malformed crypto envelope: expected 5 dot-separated segments.")

        version, alg_name, kid, b64_payload, b64_mac = segments
        if version != self.ENVELOPE_VERSION or not b64_mac:
            raise CryptoAgilityError("Unsupported envelope version or empty signature.")
        if not _KID_PATTERN.match(kid):
            raise CryptoAgilityError("Malformed key ID in envelope header.")

        suite = SUPPORTED_SUITES.get(alg_name)
        if suite is None:
            raise AlgorithmDowngradeError(f"Unsupported or unknown envelope algorithm '{alg_name}'.")

        with self._lock:
            min_suite = self._min_suite
            rec = self._keys.get(kid)
            rec_state = rec.state if rec is not None else None
            rec_suite = rec.suite if rec is not None else None
            rec_master = rec.master_key if rec is not None else None

        if suite.strength_rank < min_suite.strength_rank:
            raise AlgorithmDowngradeError(
                f"Envelope algorithm '{alg_name}' rejected by minimum floor '{min_suite.name}'."
            )
        if rec is None or rec_master is None or rec_suite is None:
            raise KeyLifecycleError(f"Unknown key ID '{kid}'.")
        if rec_state == KeyState.REVOKED:
            raise KeyLifecycleError(f"Key ID '{kid}' has been revoked.")
        if rec_suite.name != suite.name:
            raise AlgorithmDowngradeError(
                f"Algorithm mismatch for key '{kid}': header claimed '{alg_name}', key bound to '{rec_suite.name}'."
            )

        subkey = _hkdf_derive_subkey(suite=suite, master_key=rec_master, kid=kid, purpose=expected_purpose)
        sig_input = self._signing_input(
            alg=suite.name,
            kid=kid,
            purpose=expected_purpose,
            b64_payload=b64_payload,
        )
        expected_mac = hmac.new(subkey, sig_input, suite.digest_factory).digest()
        expected_b64_mac = base64.urlsafe_b64encode(expected_mac).rstrip(b"=")

        if not hmac.compare_digest(expected_b64_mac, b64_mac.encode("ascii")):
            raise CryptoAgilityError("Envelope MAC verification failed.")

        try:
            padded = b64_payload + "=" * (-len(b64_payload) % 4)
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
            canonical_b64 = base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii")
            if canonical_b64 != b64_payload:
                raise CryptoAgilityError("Non-canonical base64url payload encoding.")
        except CryptoAgilityError:
            raise
        except Exception as exc:
            raise CryptoAgilityError("Malformed base64url payload.") from exc

        return decoded
