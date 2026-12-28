"""Crash-Safe, Tamper-Evident Append-Only JSONL Audit Sink.

Extends `TamperEvidentAuditLog` with `fsync`-durable disk persistence and
fail-closed cold-start recovery using 100% Python 3.12 standard library:
1. Symlink & Strict `0o600` Owner-Only Isolation: rejects symlinked ledger paths
   or symlinked ancestor directories on every open (`O_NOFOLLOW`), creates files
   with `0o600` mode, and refuses any group/world-accessible (`st_mode & 0o077`)
   ledger file.
2. Torn-Write, Nesting-DoS & Duplicate-Key Rejection: fails closed on missing
   trailing newlines (torn writes / tail truncation), deep JSON bracket nesting
   (`> 64`), duplicate JSON keys, NUL/CR bytes, or oversized files.
3. Cryptographic Cold-Start Hydration: verifies contiguous `seq` (`1..N`),
   monotonic `timestamp_ms`, `prev_hash` linkage, canonical `details_json`, and
   HMAC-SHA256 `entry_hash` before hydrating `TamperEvidentAuditLog`.
4. Mid-Run External Truncation, Unlink & Split-Brain Detection: tracks on-disk
   `(st_dev, st_ino)` and byte length across syncs and re-verifies on-disk chain
   continuity before appending and `fsync`ing new deltas.
"""

from __future__ import annotations

import hmac
import json
import os
from pathlib import Path
import stat
import threading

from src.telemetry.audit_chain import (
    GENESIS_PREV_HASH,
    AuditEntry,
    AuditTamperError,
    TamperEvidentAuditLog,
)


_REQUIRED_RECORD_KEYS = frozenset(
    {
        "action",
        "actor",
        "details_json",
        "entry_hash",
        "prev_hash",
        "seq",
        "tenant_id",
        "timestamp_ms",
    }
)
_MAX_LINE_JSON_DEPTH = 64


class DurableAuditSinkError(AuditTamperError):
    """Fail-closed exception raised on disk tamper, symlink, permission, or split-brain errors."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_no_symlink_ancestors(path: Path, label: str) -> Path:
    probe = path if path.is_absolute() else (Path.cwd() / path)
    chain: list[Path] = [probe]
    parent = probe.parent
    while parent != parent.parent:
        chain.append(parent)
        parent = parent.parent
    for candidate in reversed(chain):
        if candidate.exists() or candidate.is_symlink():
            if candidate.is_symlink():
                raise DurableAuditSinkError(f"Refusing {label} traversing symlinked path: {candidate}")
    return probe


def _check_json_nesting_depth(raw_text: str, max_depth: int = _MAX_LINE_JSON_DEPTH) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in raw_text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                raise DurableAuditSinkError(f"JSON nesting depth exceeds limit ({max_depth}) in durable audit ledger.")
        elif ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                raise DurableAuditSinkError("Unbalanced closing bracket in durable audit ledger.")


def _strict_no_dup_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, val in pairs:
        if key in out:
            raise DurableAuditSinkError(f"Duplicate JSON key '{key}' in durable audit record.")
        out[key] = val
    return out


class DurableAppendOnlyAuditSink:
    """Thread-safe, `fsync`-flushed JSONL persistence sink for `TamperEvidentAuditLog`."""

    DEFAULT_MAX_LEDGER_BYTES = 16 * 1024 * 1024  # 16 MiB

    def __init__(
        self,
        *,
        ledger_path: Path,
        max_ledger_bytes: int = DEFAULT_MAX_LEDGER_BYTES,
    ) -> None:
        if not isinstance(ledger_path, Path):
            raise TypeError("ledger_path must be a Path.")
        if not _is_strict_int(max_ledger_bytes) or max_ledger_bytes < 1024:
            raise ValueError("max_ledger_bytes must be an integer >= 1024.")

        safe_probe = _check_no_symlink_ancestors(ledger_path, "ledger_path")
        parent_dir = safe_probe.parent
        if not parent_dir.exists():
            parent_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        st_parent = os.lstat(parent_dir)
        if stat.S_ISLNK(st_parent.st_mode) or not stat.S_ISDIR(st_parent.st_mode):
            raise DurableAuditSinkError("Audit ledger parent directory is a symlink or non-directory.")

        self._ledger_path = parent_dir.resolve() / safe_probe.name
        self._max_ledger_bytes = max_ledger_bytes
        self._lock = threading.RLock()
        self._persisted_seq = 0
        self._persisted_head_hash = GENESIS_PREV_HASH
        self._persisted_byte_size = 0
        self._persisted_inode: tuple[int, int] | None = None

        self._ensure_secure_file_exists(allow_create=True)

    @property
    def ledger_path(self) -> Path:
        return self._ledger_path

    @property
    def persisted_seq(self) -> int:
        with self._lock:
            return self._persisted_seq

    @property
    def persisted_head_hash(self) -> str:
        with self._lock:
            return self._persisted_head_hash

    def _ensure_secure_file_exists(self, *, allow_create: bool) -> os.stat_result:
        _check_no_symlink_ancestors(self._ledger_path, "ledger_path")
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        try:
            st = os.lstat(self._ledger_path)
        except FileNotFoundError as exc:
            if not allow_create:
                raise DurableAuditSinkError(
                    f"Durable audit ledger was unlinked or deleted mid-run: {self._ledger_path}"
                ) from exc
            fd = os.open(self._ledger_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
            try:
                os.fchmod(fd, 0o600)
                os.fsync(fd)
                st_created = os.fstat(fd)
            finally:
                os.close(fd)
            return st_created

        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise DurableAuditSinkError(f"Audit ledger path is a symlink or non-regular file: {self._ledger_path}")
        if (st.st_mode & 0o077) != 0:
            raise DurableAuditSinkError(
                f"Refusing group/world-accessible audit ledger '{self._ledger_path}' (mode={oct(st.st_mode & 0o777)}; expected 0o600)."
            )
        if st.st_size > self._max_ledger_bytes:
            raise DurableAuditSinkError(
                f"Audit ledger size ({st.st_size}B) exceeds max_ledger_bytes ({self._max_ledger_bytes}B)."
            )
        return st

    def _read_and_parse_disk_entries(
        self,
        *,
        allow_create: bool,
    ) -> tuple[tuple[AuditEntry, ...], int, tuple[int, int]]:
        self._ensure_secure_file_exists(allow_create=allow_create)
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self._ledger_path, os.O_RDONLY | nofollow)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o077) != 0:
                raise DurableAuditSinkError("Audit ledger failed fstat regular-file / 0o600 owner-only check.")
            if st.st_size > self._max_ledger_bytes:
                raise DurableAuditSinkError("Audit ledger exceeds max_ledger_bytes.")
            raw_bytes = os.read(fd, self._max_ledger_bytes + 1)
            if len(raw_bytes) > self._max_ledger_bytes:
                raise DurableAuditSinkError("Audit ledger read exceeded max_ledger_bytes.")
            inode_id = (st.st_dev, st.st_ino)
        finally:
            os.close(fd)

        if not raw_bytes:
            return (), 0, inode_id
        if b"\x00" in raw_bytes:
            raise DurableAuditSinkError("NUL byte corruption detected in durable audit ledger.")
        if not raw_bytes.endswith(b"\n"):
            raise DurableAuditSinkError("Torn write or tail truncation detected (missing trailing newline).")

        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DurableAuditSinkError(f"Invalid UTF-8 bytes in durable audit ledger: {exc}") from exc

        lines = text.split("\n")[:-1]
        entries: list[AuditEntry] = []
        for idx, line in enumerate(lines, start=1):
            if not line or "\r" in line:
                raise DurableAuditSinkError(f"Blank or CR-contaminated JSONL line at line {idx}.")
            _check_json_nesting_depth(line, _MAX_LINE_JSON_DEPTH)
            try:
                rec = json.loads(
                    line,
                    object_pairs_hook=_strict_no_dup_object_pairs,
                    parse_constant=self._reject_json_constants,
                )
            except DurableAuditSinkError:
                raise
            except (json.JSONDecodeError, ValueError) as exc:
                raise DurableAuditSinkError(f"Malformed JSON record at line {idx}: {exc}") from exc

            if not isinstance(rec, dict) or set(rec.keys()) != _REQUIRED_RECORD_KEYS:
                raise DurableAuditSinkError(f"Unexpected or missing JSON keys in durable audit record at line {idx}.")

            seq = rec["seq"]
            ts_ms = rec["timestamp_ms"]
            tenant_id = rec["tenant_id"]
            actor = rec["actor"]
            action = rec["action"]
            details_json = rec["details_json"]
            prev_hash = rec["prev_hash"]
            entry_hash = rec["entry_hash"]

            if not _is_strict_int(seq) or not _is_strict_int(ts_ms):
                raise DurableAuditSinkError(f"Non-integer seq or timestamp_ms at line {idx}.")
            if not all(isinstance(v, str) for v in (tenant_id, actor, action, details_json, prev_hash, entry_hash)):
                raise DurableAuditSinkError(f"Non-string audit field at line {idx}.")
            _check_json_nesting_depth(str(details_json), _MAX_LINE_JSON_DEPTH)

            entries.append(
                AuditEntry(
                    seq=int(seq),  # type: ignore[arg-type]
                    timestamp_ms=int(ts_ms),  # type: ignore[arg-type]
                    tenant_id=str(tenant_id),
                    actor=str(actor),
                    action=str(action),
                    details_json=str(details_json),
                    prev_hash=str(prev_hash),
                    entry_hash=str(entry_hash),
                )
            )
        return tuple(entries), len(raw_bytes), inode_id

    @staticmethod
    def _reject_json_constants(const_str: str) -> object:
        raise DurableAuditSinkError(f"Non-finite JSON constant '{const_str}' forbidden in durable audit ledger.")

    def recover_into_audit_log(
        self,
        audit_log: TamperEvidentAuditLog,
        *,
        expected_min_seq: int = 0,
        expected_head_hash: str | None = None,
    ) -> tuple[AuditEntry, ...]:
        """Verify on-disk JSONL chain against `audit_log`'s HMAC key and hydrate `audit_log`."""
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if not _is_strict_int(expected_min_seq) or expected_min_seq < 0:
            raise ValueError("expected_min_seq must be a non-negative integer.")

        with self._lock:
            disk_entries, byte_len, inode_id = self._read_and_parse_disk_entries(allow_create=False)
            if len(disk_entries) < expected_min_seq:
                raise DurableAuditSinkError(
                    f"Rollback/truncation detected: ledger has {len(disk_entries)} entries, expected >= {expected_min_seq}."
                )
            try:
                audit_log.verify_integrity(
                    disk_entries,
                    expected_head_hash=expected_head_hash,
                )
                audit_log.restore_verified_entries(disk_entries)
            except AuditTamperError as exc:
                raise DurableAuditSinkError(f"On-disk audit chain failed verification: {exc}") from exc

            if disk_entries:
                self._persisted_seq = disk_entries[-1].seq
                self._persisted_head_hash = disk_entries[-1].entry_hash
            else:
                self._persisted_seq = 0
                self._persisted_head_hash = GENESIS_PREV_HASH
            self._persisted_byte_size = byte_len
            self._persisted_inode = inode_id
            return disk_entries

    def sync_from_audit_log(self, audit_log: TamperEvidentAuditLog) -> int:
        """Verify `audit_log` AND live on-disk prefix continuity, then `fsync` newly appended entries."""
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")

        with self._lock:
            allow_create = self._persisted_seq == 0
            existing_disk, disk_byte_len, disk_inode = self._read_and_parse_disk_entries(allow_create=allow_create)

            if self._persisted_seq > 0:
                if self._persisted_inode is not None and disk_inode != self._persisted_inode:
                    raise DurableAuditSinkError("Durable audit ledger inode changed mid-run (file swap detected)!")
                if disk_byte_len != self._persisted_byte_size or len(existing_disk) != self._persisted_seq:
                    raise DurableAuditSinkError(
                        "External on-disk truncation, append, or modification detected between durable syncs!"
                    )
                try:
                    audit_log.verify_integrity(
                        existing_disk,
                        expected_count=self._persisted_seq,
                        expected_head_hash=self._persisted_head_hash,
                    )
                except AuditTamperError as exc:
                    raise DurableAuditSinkError(f"On-disk audit chain corrupted mid-run: {exc}") from exc
            elif existing_disk:
                try:
                    audit_log.verify_integrity(existing_disk)
                except AuditTamperError as exc:
                    raise DurableAuditSinkError(f"Existing on-disk audit chain failed verification: {exc}") from exc
                self._persisted_seq = existing_disk[-1].seq
                self._persisted_head_hash = existing_disk[-1].entry_hash
                self._persisted_byte_size = disk_byte_len
                self._persisted_inode = disk_inode
            else:
                self._persisted_inode = disk_inode
                self._persisted_byte_size = 0

            audit_log.verify_integrity()
            mem_entries = audit_log.snapshot()
            if len(mem_entries) < self._persisted_seq:
                raise DurableAuditSinkError(
                    f"Split-brain truncation: in-memory audit_log has {len(mem_entries)} entries < persisted {self._persisted_seq}."
                )

            if self._persisted_seq > 0:
                boundary_entry = mem_entries[self._persisted_seq - 1]
                if not hmac.compare_digest(
                    boundary_entry.entry_hash.encode("ascii"),
                    self._persisted_head_hash.encode("ascii"),
                ):
                    raise DurableAuditSinkError(
                        f"Split-brain divergence at seq {self._persisted_seq}: memory head != persisted disk head!"
                    )

            delta = mem_entries[self._persisted_seq :]
            if not delta:
                return 0

            serialized_lines: list[str] = []
            for item in delta:
                line_json = json.dumps(
                    {
                        "action": item.action,
                        "actor": item.actor,
                        "details_json": item.details_json,
                        "entry_hash": item.entry_hash,
                        "prev_hash": item.prev_hash,
                        "seq": item.seq,
                        "tenant_id": item.tenant_id,
                        "timestamp_ms": item.timestamp_ms,
                    },
                    separators=(",", ":"),
                    sort_keys=True,
                    allow_nan=False,
                )
                serialized_lines.append(line_json)

            payload_bytes = ("\n".join(serialized_lines) + "\n").encode("utf-8")
            nofollow = getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(self._ledger_path, os.O_WRONLY | os.O_APPEND | nofollow)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o077) != 0:
                    raise DurableAuditSinkError("Audit ledger failed fstat 0o600 security check before append.")
                if (st.st_dev, st.st_ino) != disk_inode or st.st_size != disk_byte_len:
                    raise DurableAuditSinkError("TOCTOU race detected on durable audit ledger before write.")
                if st.st_size + len(payload_bytes) > self._max_ledger_bytes:
                    raise DurableAuditSinkError("Appending audit delta would exceed max_ledger_bytes.")
                written = 0
                while written < len(payload_bytes):
                    n = os.write(fd, payload_bytes[written:])
                    if n <= 0:
                        raise DurableAuditSinkError("Short write / zero bytes written to durable audit ledger.")
                    written += n
                os.fsync(fd)
                st_after = os.fstat(fd)
            finally:
                os.close(fd)

            self._persisted_seq = delta[-1].seq
            self._persisted_head_hash = delta[-1].entry_hash
            self._persisted_byte_size = st_after.st_size
            self._persisted_inode = (st_after.st_dev, st_after.st_ino)
            return len(delta)
