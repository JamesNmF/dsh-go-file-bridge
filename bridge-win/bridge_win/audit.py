from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime
from pathlib import Path

GENESIS_HASH = "0" * 64


def now_rfc3339() -> str:
    """Return current local timezone timestamp with millisecond precision."""
    return datetime.now().astimezone().isoformat(timespec="milliseconds")


def compute_entry_hash(record_without_entry_hash: dict) -> str:
    """Compute the SHA-256 hash of the canonical JSON encoding of a record."""
    canonical = json.dumps(
        record_without_entry_hash,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest().lower()


def _tail_non_empty_lines(path: Path, limit: int) -> list[bytes]:
    """Read up to `limit` trailing non-empty lines without loading the whole file."""
    if limit <= 0:
        return []

    try:
        file_obj = path.open("rb")
    except FileNotFoundError:
        return []

    with file_obj:
        file_obj.seek(0, os.SEEK_END)
        pos = file_obj.tell()
        buffer = b""
        complete_parts: list[bytes] = []

        while pos > 0:
            read_size = min(8192, pos)
            pos -= read_size
            file_obj.seek(pos)
            buffer = file_obj.read(read_size) + buffer

            parts = buffer.split(b"\n")
            if pos > 0:
                complete_parts = parts[1:]
            else:
                complete_parts = parts

            if sum(1 for part in complete_parts if part.strip()) >= limit:
                break
        else:
            parts = buffer.split(b"\n")
            if pos > 0:
                complete_parts = parts[1:]
            else:
                complete_parts = parts

        non_empty = [part for part in complete_parts if part.strip()]
        return non_empty[-limit:]


class AuditLogger:
    """Thread-safe append-only hash-chained JSONL audit logger."""

    def __init__(self, log_path: Path) -> None:
        self.log_path = Path(log_path)
        self._lock = threading.Lock()
        self._seq = 0
        self._last_hash = GENESIS_HASH

        self.log_path.parent.mkdir(parents=True, exist_ok=True)

        try:
            file_exists = self.log_path.exists()
            file_size = self.log_path.stat().st_size if file_exists else 0
        except OSError as exc:
            raise ValueError(f"Unable to access audit log {self.log_path}: {exc}") from exc

        if not file_exists or file_size == 0:
            return

        try:
            tail = _tail_non_empty_lines(self.log_path, 1)
        except OSError as exc:
            raise ValueError(f"Unable to read audit log {self.log_path}: {exc}") from exc

        if not tail:
            return

        try:
            last_line = tail[-1].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(
                f"Audit log tail is not valid UTF-8: {self.log_path}"
            ) from exc

        try:
            last_record = json.loads(last_line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Audit log tail is corrupted: {self.log_path}") from exc

        if not isinstance(last_record, dict):
            raise ValueError(f"Audit log tail is not a JSON object: {self.log_path}")

        seq = last_record.get("seq")
        entry_hash = last_record.get("entry_hash")

        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
            raise ValueError(f"Audit log tail has invalid seq: {self.log_path}")

        if not isinstance(entry_hash, str) or len(entry_hash) != 64:
            raise ValueError(f"Audit log tail has invalid entry_hash: {self.log_path}")

        self._seq = seq
        self._last_hash = entry_hash

    def log(
        self,
        event: str,
        status: str,
        reason: str = "OK",
        client_ip: str | None = None,
        device_id: str | None = None,
        zone: str | None = None,
        rel_path: str | None = None,
        bytes_count: int | None = None,
        file_sha256: str | None = None,
        duration_ms: int | None = None,
        extra: dict | None = None,
    ) -> dict:
        """Append a new hash-chained audit record and return the written record."""
        with self._lock:
            next_seq = self._seq + 1

            record: dict = {
                "seq": next_seq,
                "ts": now_rfc3339(),
                "event": event,
                "client_ip": client_ip,
                "device_id": device_id,
                "zone": zone,
                "rel_path": rel_path,
                "bytes": bytes_count,
                "file_sha256": file_sha256,
                "status": status,
                "reason": reason,
                "duration_ms": duration_ms,
                "prev_hash": self._last_hash,
            }

            if isinstance(extra, dict):
                for key, value in extra.items():
                    if (
                        isinstance(key, str)
                        and key not in record
                        and key != "entry_hash"
                    ):
                        record[key] = value

            entry_hash = compute_entry_hash(record)
            record["entry_hash"] = entry_hash

            line = json.dumps(
                record,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            payload = (line + "\n").encode("utf-8")

            with self.log_path.open("ab") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())

            self._seq = next_seq
            self._last_hash = entry_hash

            return record

    def recent(self, limit: int = 20) -> list[dict]:
        """Return up to `limit` most recent audit records, newest first."""
        if limit <= 0:
            return []

        with self._lock:
            try:
                raw_lines = _tail_non_empty_lines(self.log_path, limit)
            except OSError:
                return []

            records: list[dict] = []
            for raw_line in reversed(raw_lines):
                try:
                    line = raw_line.decode("utf-8")
                    data = json.loads(line)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue

                if isinstance(data, dict):
                    records.append(data)
                    if len(records) >= limit:
                        break

            return records


def verify_audit_file(log_path: Path) -> tuple[bool, int, str]:
    """Verify sequence, previous-hash linkage, and entry hashes of an audit file."""
    path = Path(log_path)

    try:
        if not path.exists():
            return True, 0, "OK"
        if path.stat().st_size == 0:
            return True, 0, "OK"
    except OSError as exc:
        return False, 0, f"failed to access audit file: {exc}"

    expected_seq = 1
    previous_hash = GENESIS_HASH
    total_records = 0
    line_no = 0

    try:
        with path.open("r", encoding="utf-8") as f:
            for line_no, raw_line in enumerate(f, start=1):
                if not raw_line.strip():
                    continue

                try:
                    record = json.loads(raw_line)
                except json.JSONDecodeError as exc:
                    return False, line_no, f"invalid JSON at line {line_no}: {exc}"

                if not isinstance(record, dict):
                    return False, line_no, f"line {line_no} is not a JSON object"

                stored_hash = record.get("entry_hash")
                if not isinstance(stored_hash, str) or len(stored_hash) != 64:
                    return False, line_no, f"invalid or missing entry_hash at line {line_no}"

                seq = record.get("seq")
                if not isinstance(seq, int) or isinstance(seq, bool):
                    return False, line_no, f"invalid or missing seq at line {line_no}"

                if seq != expected_seq:
                    return False, seq, f"seq mismatch: expected {expected_seq}, got {seq}"

                prev_hash = record.get("prev_hash")
                if prev_hash != previous_hash:
                    return False, seq, f"prev_hash mismatch at seq {seq}"

                record_without_entry_hash = {
                    key: value
                    for key, value in record.items()
                    if key != "entry_hash"
                }
                computed_hash = compute_entry_hash(record_without_entry_hash)

                if computed_hash != stored_hash:
                    return False, seq, f"entry_hash mismatch at seq {seq}"

                previous_hash = stored_hash
                expected_seq += 1
                total_records += 1

    except UnicodeDecodeError as exc:
        return False, line_no, f"invalid UTF-8 at line {line_no}: {exc}"
    except OSError as exc:
        return False, line_no, f"failed to read audit file: {exc}"

    return True, total_records, "OK"
