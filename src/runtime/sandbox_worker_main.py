"""Isolated Zero-Trust Child Enclave Worker (`python3 -I -S -B`).

Invoked exclusively by `HermeticSubprocessSandbox` in a fresh OS process group
with `env={}`, `cwd=<ephemeral 0o700 jail>`, and `close_fds=True`:
1. Immediately clears `os.environ`, closes non-stdio FDs, applies baseline POSIX
   `resource.setrlimit` caps (`RLIMIT_FSIZE=0`, `RLIMIT_NOFILE=16`, `RLIMIT_CORE=0`,
   `RLIMIT_CPU=10`, `RLIMIT_AS=512MB`), and enforces an O(1) pre-parse bracket
   depth guard *before* `json.loads` on stdin.
2. Tightens `RLIMIT_CPU` and `RLIMIT_AS` to the tool's exact limits and installs
   an unremovable PEP 578 `sys.addaudithook` kernel-event guard blocking ALL file
   `open`s (`open` / `os.open`), directory traversal/listing (`os.chdir`,
   `os.fchdir`, `os.chroot`, `os.listdir`, `os.scandir`, `os.stat`, `os.lstat`,
   `os.readlink`), network sockets (`socket.*`), process spawning (`subprocess.*`,
   `os.fork`, `os.posix_spawn`, `os.exec*`, `os.system`), FFI (`ctypes.*`), and
   `fcntl.*` / `mmap.*`.
3. Evaluates only pure, deterministic, allowlisted kernel operations over bounded
   JSON stdin and emits a canonical JSON envelope to stdout.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import resource
import sys


_MAX_STDIN_BYTES = 65_536
_MAX_BRACKET_DEPTH = 24

_BLOCKED_AUDIT_PREFIXES: tuple[str, ...] = (
    "socket.",
    "subprocess.",
    "ctypes.",
    "urllib.",
    "http.",
    "ftplib.",
    "poplib.",
    "imaplib.",
    "smtplib.",
    "telnetlib.",
    "webbrowser.",
    "fcntl.",
    "mmap.",
    "glob.",
    "shutil.",
    "tempfile.",
)
_BLOCKED_AUDIT_EXACT: frozenset[str] = frozenset(
    {
        "open",
        "os.chdir",
        "os.fchdir",
        "os.chroot",
        "os.listdir",
        "os.scandir",
        "os.stat",
        "os.lstat",
        "os.readlink",
        "os.truncate",
        "os.utime",
        "os.access",
        "os.putenv",
        "os.unsetenv",
        "os.system",
        "os.popen",
        "os.fork",
        "os.forkpty",
        "os.posix_spawn",
        "os.posix_spawnp",
        "os.exec",
        "os.kill",
        "os.killpg",
        "os.chmod",
        "os.chown",
        "os.symlink",
        "os.link",
        "os.rename",
        "os.replace",
        "os.remove",
        "os.unlink",
        "os.rmdir",
        "os.mkdir",
        "builtins.input",
        "code.__new__",
        "compile",
        "exec",
    }
)


def _is_strict_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _precheck_bracket_depth(raw_json: str, max_depth: int = _MAX_BRACKET_DEPTH) -> None:
    depth = 0
    in_str = False
    esc = False
    for ch in raw_json:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{" or ch == "[":
                depth += 1
                if depth > max_depth:
                    raise ValueError(f"JSON nesting depth exceeds {max_depth}.")
            elif ch == "}" or ch == "]":
                if depth > 0:
                    depth -= 1


def _close_extra_fds() -> None:
    try:
        os.closerange(3, 256)
    except OSError:
        pass


def _apply_os_rlimits(*, cpu_seconds: int, max_memory_mb: int) -> None:
    if not _is_strict_int(cpu_seconds) or not _is_strict_int(max_memory_mb):
        raise TypeError("cpu_seconds and max_memory_mb must be strict non-bool integers.")
    cpu_lim = max(1, min(cpu_seconds, 10))
    mem_bytes = max(64, min(max_memory_mb, 512)) * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_lim, cpu_lim))
    resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (16, 16))
    if hasattr(resource, "RLIMIT_CORE"):
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _install_pep578_audit_lockdown(_jail_realpath: str = "") -> None:
    """Block ALL filesystem opens, chdir/listdir/stat, sockets, subprocesses, and FFI post-startup."""

    def _audit_guard(event: str, _args: tuple[object, ...]) -> None:
        if event in _BLOCKED_AUDIT_EXACT or event.startswith(_BLOCKED_AUDIT_PREFIXES):
            raise PermissionError(f"PEP578_ENCLAVE_AUDIT_BLOCK:{event}")

    sys.addaudithook(_audit_guard)


def _kernel_json_projection_transform(payload: dict[str, object]) -> dict[str, object]:
    """Deterministically project allowlisted fields from a list of records."""
    records = payload.get("records")
    select_keys = payload.get("select_keys")
    if not isinstance(records, list) or len(records) > 256:
        raise ValueError("'records' must be a list of <= 256 objects.")
    if not isinstance(select_keys, list) or not select_keys or len(select_keys) > 32:
        raise ValueError("'select_keys' must be a non-empty list of <= 32 field names.")
    clean_keys: list[str] = []
    for k in select_keys:
        if not isinstance(k, str) or not k or len(k) > 64:
            raise ValueError("Invalid key in 'select_keys'.")
        clean_keys.append(k)

    projected: list[dict[str, object]] = []
    for rec in records:
        if not isinstance(rec, dict):
            raise ValueError("Each item in 'records' must be an object.")
        row: dict[str, object] = {}
        for ck in clean_keys:
            if ck in rec:
                val = rec[ck]
                if val is not None and not isinstance(val, (str, int, bool)):
                    raise ValueError(f"Field '{ck}' must be a scalar str/int/bool/null.")
                row[ck] = val
        projected.append(row)
    return {"projected_count": len(projected), "rows": projected}


def _kernel_integer_statistical_summary(payload: dict[str, object]) -> dict[str, object]:
    """Compute exact integer count, sum, min, max, and median over a bounded integer vector."""
    values = payload.get("values")
    if not isinstance(values, list) or not values or len(values) > 4096:
        raise ValueError("'values' must be a non-empty list of <= 4096 strict integers.")
    clean_ints: list[int] = []
    for v in values:
        if not _is_strict_int(v):
            raise ValueError("All 'values' items must be strict integers (booleans rejected).")
        if abs(v) > 10**15:
            raise ValueError("Integer value exceeds safe 10^15 magnitude bound.")
        clean_ints.append(v)
    sorted_vals = sorted(clean_ints)
    n = len(sorted_vals)
    median_low = sorted_vals[(n - 1) // 2]
    median_high = sorted_vals[n // 2]
    return {
        "count": n,
        "max": sorted_vals[-1],
        "median_high": median_high,
        "median_low": median_low,
        "min": sorted_vals[0],
        "sum": sum(sorted_vals),
    }


def _kernel_sha256_merkle_batch_commit(payload: dict[str, object]) -> dict[str, object]:
    """Compute RFC 6962 `0x00`/`0x01` SHA-256 Merkle commitment over a batch of UTF-8 items."""
    items = payload.get("items")
    if not isinstance(items, list) or not items or len(items) > 512:
        raise ValueError("'items' must be a non-empty list of <= 512 strings.")
    leaves: list[bytes] = []
    for item in items:
        if not isinstance(item, str) or len(item) > 1024:
            raise ValueError("Each item must be a string <= 1024 chars.")
        leaves.append(hashlib.sha256(b"\x00" + item.encode("utf-8")).digest())

    def _subtree(lo: int, hi: int) -> bytes:
        span = hi - lo
        if span == 1:
            return leaves[lo]
        k = 1 << ((span - 1).bit_length() - 1)
        left = _subtree(lo, lo + k)
        right = _subtree(lo + k, hi)
        return hashlib.sha256(b"\x01" + left + right).digest()

    root_hex = _subtree(0, len(leaves)).hex()
    return {"leaf_count": len(leaves), "merkle_root_sha256": root_hex}


def _kernel_simulate_env_probe(_payload: dict[str, object]) -> dict[str, object]:
    """Return observed `os.environ` keys inside the child enclave to verify zero env leakage."""
    return {"env_keys": sorted(os.environ.keys()), "pid": os.getpid()}


def _kernel_simulate_memory_bomb(payload: dict[str, object]) -> dict[str, object]:
    """Attempt to allocate `alloc_mb` megabytes to test kernel `RLIMIT_AS` enforcement."""
    alloc_mb = payload.get("alloc_mb", 256)
    if not _is_strict_int(alloc_mb) or alloc_mb < 1 or alloc_mb > 2048:
        raise ValueError("alloc_mb must be an int in [1, 2048].")
    buf = bytearray(alloc_mb * 1024 * 1024)
    return {"allocated_bytes": len(buf)}


def _kernel_simulate_cpu_spin(_payload: dict[str, object]) -> dict[str, object]:
    """Busy-spin indefinitely to test hard wall-clock timeout and `RLIMIT_CPU` process-group kill."""
    acc = 0
    while True:
        acc = (acc + 1) & 0xFFFFFFFF
    return {"acc": acc}


def _kernel_simulate_fs_escape_probe(payload: dict[str, object]) -> dict[str, object]:
    """Attempt to read an arbitrary host path to test PEP 578 audit hook jail containment."""
    target_path = str(payload.get("path", "/etc/passwd"))
    with open(target_path, "r", encoding="utf-8") as fh:
        snippet = fh.read(32)
    return {"leaked": snippet}


def _kernel_simulate_chdir_open_escape_probe(payload: dict[str, object]) -> dict[str, object]:
    """Attempt `os.chdir('/etc') + open('passwd')` or `os.listdir('/etc')` to test PEP 578 lockdown."""
    mode = str(payload.get("mode", "chdir_open"))
    if mode == "listdir":
        entries = os.listdir("/etc")
        return {"count": len(entries)}
    os.chdir("/etc")
    with open("passwd", "r", encoding="utf-8") as fh:
        return {"leaked": fh.read(32)}


def _kernel_simulate_os_open_write_probe(_payload: dict[str, object]) -> dict[str, object]:
    """Attempt low-level `os.open` with integer `O_WRONLY | O_CREAT` flags inside the jail."""
    fd = os.open("rogue_write.txt", os.O_WRONLY | os.O_CREAT, 0o600)
    os.close(fd)
    return {"wrote": True}


def _kernel_simulate_stdout_flood_probe(payload: dict[str, object]) -> dict[str, object]:
    """Stream `flood_bytes` directly to stdout to test parent bounded pipe reader cutoff."""
    flood_bytes = payload.get("flood_bytes", 131_072)
    if not _is_strict_int(flood_bytes) or flood_bytes < 1 or flood_bytes > 16_777_216:
        raise ValueError("flood_bytes out of bounds.")
    chunk = b"A" * 4096
    rem = flood_bytes
    while rem > 0:
        step = min(4096, rem)
        sys.stdout.buffer.write(chunk[:step])
        sys.stdout.buffer.flush()
        rem -= step
    return {"flooded": flood_bytes}


def _kernel_simulate_socket_escape_probe(_payload: dict[str, object]) -> dict[str, object]:
    """Attempt to import `socket` inside the locked enclave (triggers PEP 578 open/socket block)."""
    import socket  # noqa: PLC0415

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.close()
    return {"socket_opened": True}


_KERNELS = {
    "integer_statistical_summary": _kernel_integer_statistical_summary,
    "json_projection_transform": _kernel_json_projection_transform,
    "sha256_merkle_batch_commit": _kernel_sha256_merkle_batch_commit,
    "simulate_chdir_open_escape_probe": _kernel_simulate_chdir_open_escape_probe,
    "simulate_cpu_spin": _kernel_simulate_cpu_spin,
    "simulate_env_probe": _kernel_simulate_env_probe,
    "simulate_fs_escape_probe": _kernel_simulate_fs_escape_probe,
    "simulate_memory_bomb": _kernel_simulate_memory_bomb,
    "simulate_os_open_write_probe": _kernel_simulate_os_open_write_probe,
    "simulate_socket_escape_probe": _kernel_simulate_socket_escape_probe,
    "simulate_stdout_flood_probe": _kernel_simulate_stdout_flood_probe,
}


def _reject_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key: {k}")
        out[k] = v
    return out


def main() -> int:
    _close_extra_fds()
    os.environ.clear()
    jail_real = os.path.realpath(os.getcwd())

    # Apply conservative baseline OS rlimits & PEP 578 lockdown BEFORE reading or parsing untrusted stdin!
    _apply_os_rlimits(cpu_seconds=10, max_memory_mb=512)
    _install_pep578_audit_lockdown(jail_real)

    raw_in = sys.stdin.buffer.read(_MAX_STDIN_BYTES + 1)
    if len(raw_in) > _MAX_STDIN_BYTES:
        sys.stdout.write(json.dumps({"error": "STDIN_TOO_LARGE", "ok": False}))
        sys.stdout.flush()
        return 2

    try:
        raw_text = raw_in.decode("utf-8")
        _precheck_bracket_depth(raw_text, _MAX_BRACKET_DEPTH)
        envelope = json.loads(raw_text, object_pairs_hook=_reject_dup_keys)
        if not isinstance(envelope, dict):
            raise ValueError("Envelope must be a JSON object.")
        raw_cpu = envelope.get("cpu_seconds", 2)
        raw_mem = envelope.get("max_memory_mb", 128)
        if not _is_strict_int(raw_cpu) or not _is_strict_int(raw_mem):
            raise TypeError("cpu_seconds and max_memory_mb must be strict non-bool integers.")
        cpu_sec = int(raw_cpu)
        mem_mb = int(raw_mem)
        kernel_name = str(envelope.get("kernel_name", ""))
        payload = envelope.get("payload")
        if not isinstance(payload, dict):
            raise ValueError("'payload' must be a JSON object.")
    except Exception as exc:
        sys.stdout.write(json.dumps({"error": f"BAD_REQUEST:{type(exc).__name__}", "ok": False}))
        sys.stdout.flush()
        return 2

    # Tighten RLIMIT_CPU and RLIMIT_AS downward to the tool's configured envelope caps!
    _apply_os_rlimits(cpu_seconds=cpu_sec, max_memory_mb=mem_mb)

    fn = _KERNELS.get(kernel_name)
    if fn is None:
        sys.stdout.write(json.dumps({"error": f"UNKNOWN_KERNEL:{kernel_name}", "ok": False}))
        sys.stdout.flush()
        return 3

    try:
        result = fn(payload)
        if not isinstance(result, dict):
            raise TypeError("Kernel must return a dict.")
        encoded = json.dumps(
            {"ok": True, "result": result},
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        )
    except MemoryError:
        sys.stdout.write(json.dumps({"error": "RLIMIT_MEMORY_EXCEEDED", "ok": False}))
        sys.stdout.flush()
        return 4
    except PermissionError as exc:
        sys.stdout.write(json.dumps({"error": f"SANDBOX_SECURITY_VIOLATION:{exc}", "ok": False}))
        sys.stdout.flush()
        return 5
    except Exception as exc:
        msg = f"{type(exc).__name__}:{str(exc)[:160]}"
        if not math.isfinite(0.0):
            msg = "ERR"
        sys.stdout.write(json.dumps({"error": f"KERNEL_ERROR:{msg}", "ok": False}))
        sys.stdout.flush()
        return 6

    sys.stdout.write(encoded)
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
