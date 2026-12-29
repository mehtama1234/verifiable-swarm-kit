"""Hermetic OS-Rlimit Subprocess Enclave Sandbox (`HermeticSubprocessSandbox`).

Executes allowlisted compute & data-transformation kernels inside a separate,
memory-isolated Linux/POSIX process (`python3 -I -S -B`) rather than the
orchestrator's address space:
1. Pre-Spawn Zero-Trust Admission:
   - Authenticates caller `capability_token` via `PolicyEngine` (`sandbox:execute`
     + tool-specific `required_scope`), checks `WalletShield` kill-switch, and
     pre-reserves `max_cost_micros` via `WalletShield.guard_call` *before*
     allocating a scratch directory or spawning any child process.
   - Verifies `sandbox_worker_main.py` has zero symlink ancestors and is a regular
     non-symlinked file (`os.lstat`).
2. Hermetic OS Process Isolation & Bounded Streaming Pipe Reader:
   - Launches `[sys.executable, "-I", "-S", "-B", str(worker_path)]` with
     `shell=False`, `env={}` (`os.environ.clear()`), `close_fds=True`,
     `start_new_session=True` (dedicated process group), and an ephemeral `0o700`
     scratch directory wiped unconditionally on exit.
   - Streams `stdout` and `stderr` incrementally via `selectors.DefaultSelector`
     capped strictly at `spec.max_output_bytes + 1` and `MAX_STDERR_BYTES + 1`,
     sending `os.killpg(proc.pid, signal.SIGKILL)` the instant either pipe cap or
     `spec.timeout_seconds` is exceeded (preventing unbounded parent RAM buffering!).
3. Bidirectional Separated Key/Value Secret/Worm Filtering & Single-Use Receipts:
   - Blocks registered runtime secrets, credential patterns (raw & Base64),
     BiDi/`Cf` controls, multi-chunk prompt poisoning, and cross-tenant alias
     bleed on BOTH input payloads and child stdout JSON, and cross-verifies
     `ledger_entry.tenant_id` + `ledger_entry.details_json` on receipt check.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import MappingProxyType
import unicodedata
import urllib.parse

from src.guards.wallet_shield import KillSwitchTrippedError, WalletShield
from src.resilience.containment import SelfHealingCoordinator
from src.security.ai_firewall import FirewallBlockedError, _precheck_json_nesting_depth
from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError, KeyLifecycleError, KeyState
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import AuthorizationError, PolicyEngine
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


ENCLAVE_RECEIPT_PURPOSE = "sandbox:enclave-execution-v1"

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_KERNEL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{2,63}$")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")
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

_ALLOWED_BUILTIN_KERNELS: frozenset[str] = frozenset(
    {
        "integer_statistical_summary",
        "json_projection_transform",
        "sha256_merkle_batch_commit",
        "simulate_chdir_open_escape_probe",
        "simulate_cpu_spin",
        "simulate_env_probe",
        "simulate_fs_escape_probe",
        "simulate_memory_bomb",
        "simulate_os_open_write_probe",
        "simulate_socket_escape_probe",
        "simulate_stdout_flood_probe",
    }
)


class EnclaveSandboxError(PermissionError):
    """Base fail-closed error for OS-rlimit subprocess enclave execution."""


class EnclaveResourceTimeoutError(EnclaveSandboxError):
    """Raised when a sandboxed subprocess exceeds wall-clock timeout, pipe cap, CPU rlimit, or RLIMIT_AS."""


class EnclaveSecurityViolationError(EnclaveSandboxError):
    """Raised when a sandboxed worker trips PEP 578 audit lockdown, leaks secrets, or bleeds cross-tenant data."""


class EnclaveReceiptVerificationError(EnclaveSandboxError):
    """Raised when a `sandbox:enclave-execution-v1` receipt fails verification or is replayed."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key '{k}' in enclave JSON payload.")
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


def _verify_worker_script_path(worker_path: Path) -> Path:
    cur = worker_path if worker_path.is_absolute() else (Path.cwd() / worker_path)
    chain: list[Path] = [cur]
    parent = cur.parent
    while parent != parent.parent:
        chain.append(parent)
        parent = parent.parent
    for candidate in reversed(chain):
        st = os.lstat(candidate)
        if stat.S_ISLNK(st.st_mode):
            raise EnclaveSecurityViolationError(f"Refusing enclave worker path traversing symlink: {candidate}")
    st_file = os.lstat(cur)
    if stat.S_ISLNK(st_file.st_mode) or not stat.S_ISREG(st_file.st_mode):
        raise EnclaveSecurityViolationError("Enclave worker script must be a regular non-symlinked file.")
    return cur.resolve()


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


def _scan_enclave_string_buckets(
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
                raise EnclaveSecurityViolationError("Encoded Unicode format/BiDi character blocked in enclave payload.")
            nfkc = unicodedata.normalize("NFKC", unq)
            poison = _detect_prompt_poisoning(unq) or _detect_prompt_poisoning(nfkc)
            if poison is not None:
                raise EnclaveSecurityViolationError(f"Prompt poisoning blocked in enclave payload ({poison}).")
            no_ws = _WS_RE.sub("", nfkc)
            low_no_ws = no_ws.lower()
            for spat in _HIGH_CONF_SECRET_PATTERNS:
                if spat.search(nfkc):
                    raise EnclaveSecurityViolationError("Credential pattern leak blocked in enclave payload.")
            for sec, sec_b in zip(registered_secrets, secret_bytes_list):
                if sec in unq or sec in nfkc or sec in no_ws:
                    raise EnclaveSecurityViolationError("Registered runtime secret blocked in enclave payload.")
                sec_hex = sec_b.hex()
                if len(sec_hex) >= 10 and (sec_hex in low_no_ws or sec_hex[1:-1] in low_no_ws):
                    raise EnclaveSecurityViolationError("Hex-encoded runtime secret blocked in enclave payload.")
                for bm in _b64_invariants(sec_b):
                    if bm in no_ws:
                        raise EnclaveSecurityViolationError("Base64-encoded runtime secret blocked in enclave payload.")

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
                            raise EnclaveSecurityViolationError(
                                "Decoded Base64 runtime secret blocked in enclave payload."
                            )
                    dec_text = dec.decode("utf-8", errors="ignore")
                    if dec_text:
                        if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                            raise EnclaveSecurityViolationError("Decoded Base64 prompt worm blocked in enclave payload.")
                        for spat in _HIGH_CONF_SECRET_PATTERNS:
                            if spat.search(dec_text):
                                raise EnclaveSecurityViolationError(
                                    "Decoded Base64 credential pattern blocked in enclave payload."
                                )


def _deep_freeze_and_scan_json(
    value: object,
    *,
    expected_tenant_id: str,
    registered_secrets: Sequence[str],
    key_strings: list[str],
    value_strings: list[str],
    depth: int = 0,
    max_depth: int = 16,
) -> object:
    if depth > max_depth:
        raise EnclaveSecurityViolationError(f"Enclave JSON exceeds max_depth={max_depth}.")
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float (NaN/Infinity) forbidden in enclave JSON.")
        return value
    if isinstance(value, str):
        if "\x00" in value:
            raise ValueError("NUL byte forbidden in enclave JSON string.")
        value.encode("utf-8")
        if any(unicodedata.category(ch) == "Cf" for ch in value):
            raise EnclaveSecurityViolationError("Unicode format/BiDi control characters forbidden in enclave JSON.")
        poison = _detect_prompt_poisoning(value)
        if poison is not None:
            raise EnclaveSecurityViolationError(f"Prompt poisoning blocked in enclave JSON ({poison}).")
        value_strings.append(value)
        return value
    if isinstance(value, Mapping):
        out: dict[str, object] = {}
        for k, v in value.items():
            if not isinstance(k, str) or not k or len(k) > 128:
                raise ValueError("Enclave JSON keys must be non-empty strings <= 128 chars.")
            if k in _FORBIDDEN_KEYS or (k.startswith("__") and k.endswith("__")):
                raise EnclaveSecurityViolationError(f"Forbidden prototype/dunder key in enclave JSON: {k!r}")
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F or unicodedata.category(ch) == "Cf" for ch in k):
                raise EnclaveSecurityViolationError("Control or BiDi format characters forbidden in enclave JSON keys.")
            k.encode("utf-8")
            key_strings.append(k)
            norm_k = _NON_ALNUM_RE.sub("", k.lower())
            if norm_k in _TENANT_KEY_ALIASES:
                if not isinstance(v, str) or not hmac.compare_digest(
                    v.encode("utf-8"),
                    expected_tenant_id.encode("utf-8"),
                ):
                    raise EnclaveSecurityViolationError(
                        f"Cross-tenant or non-string tenant alias bleed in enclave field '{k}'."
                    )
            out[k] = _deep_freeze_and_scan_json(
                v,
                expected_tenant_id=expected_tenant_id,
                registered_secrets=registered_secrets,
                key_strings=key_strings,
                value_strings=value_strings,
                depth=depth + 1,
                max_depth=max_depth,
            )
        if depth == 0:
            _scan_enclave_string_buckets(
                (value_strings, key_strings, key_strings + value_strings),
                registered_secrets=registered_secrets,
            )
        return MappingProxyType(out)
    if isinstance(value, (list, tuple)):
        if len(value) > 4096:
            raise EnclaveSecurityViolationError("Enclave JSON array exceeds 4096 items.")
        return tuple(
            _deep_freeze_and_scan_json(
                item,
                expected_tenant_id=expected_tenant_id,
                registered_secrets=registered_secrets,
                key_strings=key_strings,
                value_strings=value_strings,
                depth=depth + 1,
                max_depth=max_depth,
            )
            for item in value
        )
    raise TypeError(f"Unsupported value type in enclave JSON: {type(value).__name__}")


def _thaw_for_json(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(k): _thaw_for_json(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_thaw_for_json(v) for v in value]
    return value


def _kill_process_group_cleanly(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    if proc.stdin is not None and not proc.stdin.closed:
        try:
            proc.stdin.close()
        except OSError:
            pass
    if proc.stdout is not None and not proc.stdout.closed:
        try:
            proc.stdout.close()
        except OSError:
            pass
    if proc.stderr is not None and not proc.stderr.closed:
        try:
            proc.stderr.close()
        except OSError:
            pass
    try:
        proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        pass


@dataclass(frozen=True)
class EnclaveToolSpec:
    """Resource-bounded execution contract for a subprocess enclave tool."""

    tool_name: str
    kernel_name: str
    required_scope: str
    max_cost_micros: int
    timeout_seconds: float = 2.0
    cpu_rlimit_seconds: int = 2
    max_memory_mb: int = 128
    max_output_bytes: int = 65_536

    def __post_init__(self) -> None:
        _validate_id(self.tool_name, "tool_name")
        if not isinstance(self.kernel_name, str) or not _KERNEL_NAME_RE.match(self.kernel_name):
            raise ValueError("kernel_name must match ^[a-z][a-z0-9_]{2,63}$.")
        if self.kernel_name not in _ALLOWED_BUILTIN_KERNELS:
            raise ValueError(f"Unknown or unverified enclave kernel '{self.kernel_name}'.")
        _validate_clean_str(self.required_scope, "required_scope", max_len=64)
        if not _is_strict_int(self.max_cost_micros) or self.max_cost_micros < 1 or self.max_cost_micros > 1_000_000:
            raise ValueError("max_cost_micros must be an integer in [1, 1000000].")
        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, (int, float))
            or not math.isfinite(self.timeout_seconds)
            or self.timeout_seconds <= 0.0
            or self.timeout_seconds > 10.0
        ):
            raise ValueError("timeout_seconds must be a finite number in (0, 10.0].")
        if not _is_strict_int(self.cpu_rlimit_seconds) or self.cpu_rlimit_seconds < 1 or self.cpu_rlimit_seconds > 10:
            raise ValueError("cpu_rlimit_seconds must be an integer in [1, 10].")
        if not _is_strict_int(self.max_memory_mb) or self.max_memory_mb < 64 or self.max_memory_mb > 512:
            raise ValueError("max_memory_mb must be an integer in [64, 512].")
        if (
            not _is_strict_int(self.max_output_bytes)
            or self.max_output_bytes < 256
            or self.max_output_bytes > 262_144
        ):
            raise ValueError("max_output_bytes must be an integer in [256, 262144].")


@dataclass(frozen=True)
class EnclaveExecutionReceipt:
    """Verified outcome and sealed proof from an isolated OS subprocess enclave run."""

    tool_name: str
    kernel_name: str
    tenant_id: str
    actor_subject: str
    input_sha256: str
    output_sha256: str
    frozen_output: Mapping[str, object]
    charged_cost_micros: int
    audit_seq: int
    sealed_enclave_receipt: str


class HermeticSubprocessSandbox:
    """Process-isolated OS-rlimit enclave executor with PEP 578 lockdown and single-use receipts."""

    MAX_STDIN_BYTES = 65_536
    MAX_STDERR_BYTES = 16_384
    MAX_REGISTERED_SPECS = 128
    MAX_CONSUMED_RECEIPTS = 4_096

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        worker_script_path: Path | None = None,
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

        default_worker = Path(__file__).resolve().parent / "sandbox_worker_main.py"
        target_worker = default_worker if worker_script_path is None else Path(worker_script_path)
        self._worker_path = _verify_worker_script_path(target_worker)

        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment

        self._lock = threading.Lock()
        self._specs: dict[str, EnclaveToolSpec] = {}
        self._registered_secrets: set[str] = set()
        self._consumed_receipt_seqs: set[int] = set()
        self._evicted_receipt_seq_watermark: int = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        """Register a runtime secret so it can never cross into or out of the subprocess enclave."""
        if not isinstance(secret_value, str) or len(secret_value) < 6 or "\x00" in secret_value:
            raise ValueError("secret_value must be a non-NUL string of >= 6 chars.")
        secret_value.encode("utf-8")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("HermeticSubprocessSandbox requires an ACTIVE key in CryptoAgileKeyRing.")

    def register_enclave_tool(self, spec: EnclaveToolSpec) -> None:
        if not isinstance(spec, EnclaveToolSpec):
            raise TypeError("spec must be an EnclaveToolSpec.")
        with self._lock:
            existing = self._specs.get(spec.tool_name)
            if existing is not None:
                if existing != spec:
                    raise ValueError(f"Conflicting EnclaveToolSpec already registered for '{spec.tool_name}'.")
                return
            if len(self._specs) >= self.MAX_REGISTERED_SPECS:
                raise EnclaveSandboxError(f"Maximum enclave tool specs ({self.MAX_REGISTERED_SPECS}) reached.")
            self._specs[spec.tool_name] = spec

    def _stream_bounded_pipes(
        self,
        *,
        proc: subprocess.Popen[bytes],
        stdin_bytes: bytes,
        timeout_seconds: float,
        max_output_bytes: int,
    ) -> tuple[bytes, bool, bool]:
        """Stream stdout/stderr up to hard byte caps without buffering unbounded child pipe floods."""
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        deadline = time.monotonic() + float(timeout_seconds)

        # Write <= 64KB stdin (fits within Linux 64KB pipe buffer) and close immediately
        try:
            proc.stdin.write(stdin_bytes)
            proc.stdin.flush()
        except BrokenPipeError:
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

        out_buf = bytearray()
        err_buf = bytearray()
        timed_out = False
        overflowed = False

        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
            sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")
            while sel.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    timed_out = True
                    break
                events = sel.select(timeout=min(remaining, 0.05))
                if not events:
                    if proc.poll() is not None and not sel.get_map():
                        break
                    continue
                for key, _ in events:
                    fd = key.fd
                    tag = key.data
                    try:
                        chunk = os.read(fd, 4096)
                    except OSError:
                        chunk = b""
                    if not chunk:
                        sel.unregister(key.fileobj)
                        continue
                    if tag == "stdout":
                        out_buf.extend(chunk)
                        if len(out_buf) > max_output_bytes:
                            overflowed = True
                            break
                    else:
                        err_buf.extend(chunk)
                        if len(err_buf) > self.MAX_STDERR_BYTES:
                            overflowed = True
                            break
                if overflowed:
                    break

        if timed_out or overflowed:
            _kill_process_group_cleanly(proc)
            return bytes(out_buf), timed_out, overflowed

        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            _kill_process_group_cleanly(proc)
            return bytes(out_buf), True, False

        try:
            proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _kill_process_group_cleanly(proc)
            return bytes(out_buf), True, False

        return bytes(out_buf), False, False

    def execute_in_enclave(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        tool_name: str,
        payload: Mapping[str, object],
        raw_stdin_override_for_testing: bytes | None = None,
    ) -> EnclaveExecutionReceipt:
        """Authorize, meter, and run `tool_name` in a fresh `python3 -I -S -B` rlimit-jailed subprocess."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(tool_name, "tool_name")
        if not isinstance(payload, Mapping):
            raise TypeError("payload must be a Mapping.")

        self._ensure_active_key()

        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="sandbox:execute",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._lock:
            spec = self._specs.get(tool_name)
            secrets_snap = tuple(self._registered_secrets)

        if spec is None:
            raise AuthorizationError(f"Enclave tool '{tool_name}' is not registered.")
        if spec.required_scope not in claims.scopes:
            raise AuthorizationError(
                f"Caller token lacks required enclave tool scope '{spec.required_scope}' for '{tool_name}'."
            )

        verified_worker = _verify_worker_script_path(self._worker_path)

        frozen_in = _deep_freeze_and_scan_json(
            payload,
            expected_tenant_id=claims.tenant_id,
            registered_secrets=secrets_snap,
            key_strings=[],
            value_strings=[],
        )
        assert isinstance(frozen_in, Mapping)
        canonical_in_bytes = json.dumps(
            _thaw_for_json(frozen_in),
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
        input_sha256 = hashlib.sha256(canonical_in_bytes).hexdigest()

        if raw_stdin_override_for_testing is not None:
            if not isinstance(raw_stdin_override_for_testing, bytes):
                raise TypeError("raw_stdin_override_for_testing must be bytes.")
            stdin_envelope_bytes = raw_stdin_override_for_testing
        else:
            stdin_envelope_bytes = json.dumps(
                {
                    "cpu_seconds": spec.cpu_rlimit_seconds,
                    "kernel_name": spec.kernel_name,
                    "max_memory_mb": spec.max_memory_mb,
                    "payload": _thaw_for_json(frozen_in),
                },
                separators=(",", ":"),
                sort_keys=True,
                allow_nan=False,
            ).encode("utf-8")
            if len(stdin_envelope_bytes) > self.MAX_STDIN_BYTES:
                raise EnclaveSecurityViolationError(
                    f"Enclave stdin envelope ({len(stdin_envelope_bytes)}B) exceeds {self.MAX_STDIN_BYTES}B cap."
                )

        with self._shield.guard_call(tenant_id=claims.tenant_id, max_cost_micros=spec.max_cost_micros) as settle:
            jail_dir = Path(tempfile.mkdtemp(prefix="vsk_enclave_"))
            os.chmod(jail_dir, 0o700)
            proc: subprocess.Popen[bytes] | None = None
            try:
                proc = subprocess.Popen(
                    [sys.executable, "-I", "-S", "-B", str(verified_worker)],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    cwd=str(jail_dir),
                    env={},
                    close_fds=True,
                    start_new_session=True,
                    shell=False,
                )
                raw_out, timed_out, overflowed = self._stream_bounded_pipes(
                    proc=proc,
                    stdin_bytes=stdin_envelope_bytes,
                    timeout_seconds=spec.timeout_seconds,
                    max_output_bytes=spec.max_output_bytes,
                )
                if timed_out:
                    self._audit.append(
                        tenant_id=claims.tenant_id,
                        actor=claims.subject,
                        action="ENCLAVE_SANDBOX_TIMEOUT_KILLED",
                        details={"kernel_name": spec.kernel_name, "tool_name": tool_name},
                    )
                    self._containment.record_tenant_anomaly(
                        tenant_id=claims.tenant_id,
                        reason=f"EnclaveTimeout:{tool_name}",
                    )
                    raise EnclaveResourceTimeoutError(
                        f"Enclave tool '{tool_name}' exceeded {spec.timeout_seconds}s timeout and was SIGKILLed."
                    )
                if overflowed:
                    self._audit.append(
                        tenant_id=claims.tenant_id,
                        actor=claims.subject,
                        action="ENCLAVE_SANDBOX_OUTPUT_FLOOD_KILLED",
                        details={"max_output_bytes": spec.max_output_bytes, "tool_name": tool_name},
                    )
                    self._containment.record_tenant_anomaly(
                        tenant_id=claims.tenant_id,
                        reason=f"EnclaveStdoutOverflow:{tool_name}",
                    )
                    raise EnclaveResourceTimeoutError(
                        f"Enclave tool '{tool_name}' exceeded {spec.max_output_bytes}B pipe cap and was SIGKILLed."
                    )
            finally:
                if proc is not None:
                    if proc.poll() is None:
                        _kill_process_group_cleanly(proc)
                    else:
                        for stream in (proc.stdin, proc.stdout, proc.stderr):
                            if stream is not None and not stream.closed:
                                try:
                                    stream.close()
                                except OSError:
                                    pass
                shutil.rmtree(jail_dir, ignore_errors=True)

            rc = proc.returncode
            if rc is not None and rc < 0:
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="ENCLAVE_SANDBOX_RLIMIT_SIGNAL_KILLED",
                    details={"returncode": rc, "tool_name": tool_name},
                )
                self._containment.record_tenant_anomaly(
                    tenant_id=claims.tenant_id,
                    reason=f"EnclaveSignal:{rc}:{tool_name}",
                )
                raise EnclaveResourceTimeoutError(
                    f"Enclave child for '{tool_name}' terminated by OS rlimit signal (rc={rc})."
                )

            try:
                out_text = raw_out.decode("utf-8")
                _precheck_json_nesting_depth(out_text, 18)
                worker_doc = json.loads(out_text, object_pairs_hook=_reject_duplicate_json_keys)
            except (FirewallBlockedError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
                self._containment.record_tenant_anomaly(
                    tenant_id=claims.tenant_id,
                    reason=f"EnclaveMalformedOutput:{tool_name}",
                )
                raise EnclaveSecurityViolationError(
                    f"Enclave worker emitted invalid/deep/duplicate-key JSON for '{tool_name}': {exc}"
                ) from exc

            if not isinstance(worker_doc, dict) or worker_doc.get("ok") is not True:
                err_code = str(worker_doc.get("error", f"EXIT_{rc}")) if isinstance(worker_doc, dict) else f"EXIT_{rc}"
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="ENCLAVE_SANDBOX_EXECUTION_BLOCKED",
                    details={"error": err_code[:160], "returncode": rc, "tool_name": tool_name},
                )
                self._containment.record_tenant_anomaly(
                    tenant_id=claims.tenant_id,
                    reason=f"EnclaveError:{tool_name}",
                )
                if "RLIMIT_MEMORY_EXCEEDED" in err_code:
                    raise EnclaveResourceTimeoutError(
                        f"Enclave tool '{tool_name}' exceeded RLIMIT_AS ({spec.max_memory_mb}MB) cap."
                    )
                if "SANDBOX_SECURITY_VIOLATION" in err_code:
                    raise EnclaveSecurityViolationError(
                        f"Enclave tool '{tool_name}' blocked by PEP 578 lockdown: {err_code}"
                    )
                raise EnclaveSandboxError(f"Enclave tool '{tool_name}' failed closed: {err_code}")

            raw_result = worker_doc.get("result")
            if not isinstance(raw_result, Mapping):
                raise EnclaveSecurityViolationError("Enclave worker 'result' field must be a JSON object.")

            frozen_out = _deep_freeze_and_scan_json(
                raw_result,
                expected_tenant_id=claims.tenant_id,
                registered_secrets=secrets_snap,
                key_strings=[],
                value_strings=[],
            )
            assert isinstance(frozen_out, Mapping)
            settle(spec.max_cost_micros)

        canonical_out_bytes = json.dumps(
            _thaw_for_json(frozen_out),
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
        output_sha256 = hashlib.sha256(canonical_out_bytes).hexdigest()

        entry = self._audit.append(
            tenant_id=claims.tenant_id,
            actor=claims.subject,
            action="ENCLAVE_SANDBOX_EXECUTED",
            details={
                "charged_cost_micros": spec.max_cost_micros,
                "input_sha256": input_sha256,
                "kernel_name": spec.kernel_name,
                "output_sha256": output_sha256,
                "tool_name": tool_name,
            },
        )

        receipt_doc = {
            "actor_subject": claims.subject,
            "audit_entry_hash": entry.entry_hash,
            "audit_seq": entry.seq,
            "charged_cost_micros": spec.max_cost_micros,
            "input_sha256": input_sha256,
            "kernel_name": spec.kernel_name,
            "output_sha256": output_sha256,
            "tenant_id": claims.tenant_id,
            "tool_name": tool_name,
        }
        sealed = self._keyring.seal(
            payload=json.dumps(receipt_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            purpose=ENCLAVE_RECEIPT_PURPOSE,
        )
        return EnclaveExecutionReceipt(
            tool_name=tool_name,
            kernel_name=spec.kernel_name,
            tenant_id=claims.tenant_id,
            actor_subject=claims.subject,
            input_sha256=input_sha256,
            output_sha256=output_sha256,
            frozen_output=frozen_out,
            charged_cost_micros=spec.max_cost_micros,
            audit_seq=entry.seq,
            sealed_enclave_receipt=sealed,
        )

    def verify_execution_receipt(
        self,
        *,
        sealed_enclave_receipt: str,
        expected_tenant_id: str,
        expected_tool_name: str,
        expected_output_sha256: str | None = None,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify ledger anchoring, details_json claims, and single-use consumption of an enclave receipt."""
        if not isinstance(sealed_enclave_receipt, str) or not sealed_enclave_receipt:
            raise EnclaveReceiptVerificationError("sealed_enclave_receipt must be a non-empty string.")
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(expected_tool_name, "expected_tool_name")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise EnclaveReceiptVerificationError(f"Kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw = self._keyring.open(
                envelope=sealed_enclave_receipt,
                expected_purpose=ENCLAVE_RECEIPT_PURPOSE,
            )
            text = raw.decode("utf-8")
            _precheck_json_nesting_depth(text, 10)
            doc = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise EnclaveReceiptVerificationError(f"Enclave receipt envelope check failed: {exc}") from exc

        if not isinstance(doc, dict):
            raise EnclaveReceiptVerificationError("Malformed enclave receipt JSON.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise EnclaveReceiptVerificationError("Enclave receipt tenant_id mismatch.")
        if not hmac.compare_digest(str(doc.get("tool_name", "")).encode("utf-8"), expected_tool_name.encode("utf-8")):
            raise EnclaveReceiptVerificationError("Enclave receipt tool_name mismatch.")
        if expected_output_sha256 is not None and not hmac.compare_digest(
            str(doc.get("output_sha256", "")).encode("ascii"),
            expected_output_sha256.encode("ascii"),
        ):
            raise EnclaveReceiptVerificationError("Enclave receipt output_sha256 mismatch.")

        seq = doc.get("audit_seq")
        entry_hash = doc.get("audit_entry_hash")
        if not _is_strict_int(seq) or int(seq) <= 0 or not isinstance(entry_hash, str) or len(entry_hash) != 64:
            raise EnclaveReceiptVerificationError("Enclave receipt missing valid audit_seq or audit_entry_hash.")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise EnclaveReceiptVerificationError(f"Audit chain integrity failed: {exc}") from exc
        if int(seq) > len(entries):
            raise EnclaveReceiptVerificationError("Enclave receipt audit_seq exceeds audit ledger length.")
        ledger_entry = entries[int(seq) - 1]
        if (
            ledger_entry.action != "ENCLAVE_SANDBOX_EXECUTED"
            or not hmac.compare_digest(ledger_entry.tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8"))
            or not hmac.compare_digest(ledger_entry.entry_hash.encode("ascii"), entry_hash.encode("ascii"))
        ):
            raise EnclaveReceiptVerificationError("Enclave receipt audit_entry_hash/tenant mismatch against ledger.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 10)
            details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ValueError, json.JSONDecodeError) as exc:
            raise EnclaveReceiptVerificationError(f"Corrupted enclave audit details_json: {exc}") from exc

        if (
            not isinstance(details, dict)
            or details.get("tool_name") != expected_tool_name
            or details.get("kernel_name") != doc.get("kernel_name")
            or details.get("input_sha256") != doc.get("input_sha256")
            or details.get("output_sha256") != doc.get("output_sha256")
            or details.get("charged_cost_micros") != doc.get("charged_cost_micros")
        ):
            raise EnclaveReceiptVerificationError("Enclave receipt claims diverge from live audit details_json!")

        with self._lock:
            if int(seq) <= self._evicted_receipt_seq_watermark or int(seq) in self._consumed_receipt_seqs:
                raise EnclaveReceiptVerificationError(f"Replay detected for enclave receipt at seq={seq}.")
            if consume_once:
                self._consumed_receipt_seqs.add(int(seq))
                if len(self._consumed_receipt_seqs) > self.MAX_CONSUMED_RECEIPTS:
                    lowest = min(self._consumed_receipt_seqs)
                    self._consumed_receipt_seqs.remove(lowest)
                    self._evicted_receipt_seq_watermark = max(self._evicted_receipt_seq_watermark, lowest)

        return MappingProxyType(doc)
