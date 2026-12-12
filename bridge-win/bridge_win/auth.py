"""Thread-safe pairing, bearer token verification, and pause/idle control."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from .audit import now_rfc3339
from .errors import make_error

PAIR_TTL_SECONDS = 60
PAIR_MAX_FAILURES = 5
PAIR_LOCKOUT_SECONDS = 300
DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,64}$")

__all__ = [
    "AuthManager",
    "DEVICE_ID_RE",
    "PAIR_LOCKOUT_SECONDS",
    "PAIR_MAX_FAILURES",
    "PAIR_TTL_SECONDS",
    "PairedDevice",
    "PairingWindow",
    "sha256_hex",
]


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest().lower()


def _ts_rfc3339(ts: float) -> str:
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="milliseconds")


@dataclass
class PairedDevice:
    device_id: str
    device_name: str
    token_sha256: str
    paired_at: str
    expires_at: str | None
    expires_at_ts: float | None


@dataclass
class PairingWindow:
    code: str
    opened_mono: float
    expires_mono: float
    expires_unix: int
    failures: int = 0


class AuthManager:
    """Manages single-device pairing, SHA-256 token storage, and pause/idle lock."""

    def __init__(self, state_dir: Path) -> None:
        self._state_dir = Path(state_dir)
        self._lock = threading.RLock()
        self._paired_device: PairedDevice | None = None
        self._revoked_hashes: list[str] = []
        self._pairing: PairingWindow | None = None
        self._lockout_until: float = 0.0
        self._paused: bool = False
        self._last_activity_mono: float = time.monotonic()
        self._load_state()

    def _load_state(self) -> None:
        path = self._state_dir / "auth.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            return
        if not isinstance(data, dict):
            return
        revoked = data.get("revoked_hashes")
        if isinstance(revoked, list):
            self._revoked_hashes = [item for item in revoked if isinstance(item, str)][-10:]
        device = data.get("paired_device")
        if isinstance(device, dict):
            try:
                expires_at = device["expires_at"]
                raw_expiry = device["expires_at_ts"]
                expires_at_ts = None if raw_expiry is None else float(raw_expiry)
                if expires_at_ts is None:
                    if expires_at is not None:
                        return
                elif not isinstance(expires_at, str) or not math.isfinite(expires_at_ts):
                    return
                self._paired_device = PairedDevice(
                    device_id=str(device["device_id"]),
                    device_name=str(device["device_name"]),
                    token_sha256=str(device["token_sha256"]),
                    paired_at=str(device["paired_at"]),
                    expires_at=expires_at,
                    expires_at_ts=expires_at_ts,
                )
            except (KeyError, TypeError, ValueError):
                self._paired_device = None

    def _save_state(self) -> None:
        self._state_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "paired_device": asdict(self._paired_device) if self._paired_device is not None else None,
            "revoked_hashes": self._revoked_hashes[-10:],
        }
        path = self._state_dir / "auth.json"
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        os.replace(tmp, path)

    def _add_revoked(self, token_sha256: str) -> None:
        if not token_sha256:
            return
        self._revoked_hashes = [h for h in self._revoked_hashes if h != token_sha256]
        self._revoked_hashes.append(token_sha256)
        self._revoked_hashes = self._revoked_hashes[-10:]

    def _lockout_remaining_locked(self, now_mono: float) -> int:
        if now_mono >= self._lockout_until:
            return 0
        return int(math.ceil(self._lockout_until - now_mono))

    def _pairing_remaining_locked(self, now_mono: float) -> int:
        if self._pairing is None:
            return 0
        remaining = self._pairing.expires_mono - now_mono
        if remaining <= 0:
            self._pairing = None
            return 0
        return int(math.ceil(remaining))

    def is_paired(self) -> bool:
        with self._lock:
            return self._paired_device is not None

    def get_paired_device(self) -> PairedDevice | None:
        with self._lock:
            return self._paired_device

    def is_locked_out(self) -> bool:
        with self._lock:
            return self._lockout_remaining_locked(time.monotonic()) > 0

    def lockout_remaining(self) -> int:
        with self._lock:
            return self._lockout_remaining_locked(time.monotonic())

    def open_pairing_window(self) -> PairingWindow:
        with self._lock:
            now = time.monotonic()
            retry_after = self._lockout_remaining_locked(now)
            if retry_after > 0:
                raise make_error(
                    "PAIRING_LOCKED",
                    "Pairing is temporarily locked due to repeated failures.",
                    retry_after_sec=retry_after,
                )
            code = f"{secrets.randbelow(1_000_000):06d}"
            window = PairingWindow(
                code=code,
                opened_mono=now,
                expires_mono=now + PAIR_TTL_SECONDS,
                expires_unix=int(time.time() + PAIR_TTL_SECONDS),
            )
            self._pairing = window
            return window

    def close_pairing_window(self) -> None:
        with self._lock:
            self._pairing = None

    def is_pairing_open(self) -> bool:
        with self._lock:
            return self._pairing_remaining_locked(time.monotonic()) > 0

    def get_pairing_status(self) -> dict[str, object]:
        with self._lock:
            now = time.monotonic()
            retry_after = self._lockout_remaining_locked(now)
            remaining = self._pairing_remaining_locked(now)
            window = self._pairing
            is_open = window is not None and remaining > 0
            return {
                "open": is_open,
                "remaining_sec": remaining,
                "locked": retry_after > 0,
                "retry_after_sec": retry_after,
                "code": window.code if is_open else "",
                "expires_unix": window.expires_unix if is_open else 0,
            }

    def pair(
        self,
        code: str,
        device_id: str,
        device_name: str,
        ttl_days: int | None = 7,
    ) -> tuple[str, PairedDevice]:
        with self._lock:
            now = time.monotonic()
            retry_after = self._lockout_remaining_locked(now)
            if retry_after > 0:
                raise make_error(
                    "PAIRING_LOCKED",
                    "Pairing is temporarily locked due to repeated failures.",
                    retry_after_sec=retry_after,
                )

            if not isinstance(code, str) or re.fullmatch(r"\d{6}", code) is None:
                raise make_error("INVALID_REQUEST", "code must be a 6-digit string.")
            if not isinstance(device_id, str) or DEVICE_ID_RE.fullmatch(device_id) is None:
                raise make_error("INVALID_REQUEST", "device_id format is invalid.")
            if not isinstance(device_name, str):
                raise make_error("INVALID_REQUEST", "device_name must be a string.")
            name = device_name.strip()
            if not (1 <= len(name) <= 64):
                raise make_error("INVALID_REQUEST", "device_name must be 1-64 characters.")
            if ttl_days is not None and (type(ttl_days) is not int or ttl_days <= 0):
                raise make_error("INVALID_REQUEST", "ttl_days must be a positive integer or None.")

            if self._pairing is None:
                raise make_error("PAIRING_DISABLED", "Pairing window is not open.")
            if now >= self._pairing.expires_mono:
                self._pairing = None
                raise make_error("PAIRING_CODE_INVALID", "Pairing code has expired.")

            window = self._pairing
            if not hmac.compare_digest(code, window.code):
                window.failures += 1
                if window.failures >= PAIR_MAX_FAILURES:
                    self._pairing = None
                    self._lockout_until = now + PAIR_LOCKOUT_SECONDS
                    raise make_error(
                        "PAIRING_LOCKED",
                        "Too many invalid pairing attempts.",
                        retry_after_sec=PAIR_LOCKOUT_SECONDS,
                    )
                raise make_error("PAIRING_CODE_INVALID", "Invalid pairing code.")

            self._pairing = None
            if self._paired_device is not None:
                self._add_revoked(self._paired_device.token_sha256)

            token = secrets.token_urlsafe(32)
            expires_ts = None if ttl_days is None else time.time() + ttl_days * 86400
            device = PairedDevice(
                device_id=device_id,
                device_name=name,
                token_sha256=sha256_hex(token),
                paired_at=now_rfc3339(),
                expires_at=None if expires_ts is None else _ts_rfc3339(expires_ts),
                expires_at_ts=expires_ts,
            )
            self._paired_device = device
            self._last_activity_mono = now
            self._save_state()
            return token, device

    def verify_bearer(self, auth_header: str | None) -> PairedDevice:
        if not auth_header:
            raise make_error("UNAUTHORIZED", "Missing Authorization header.")
        parts = auth_header.strip().split()
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
            raise make_error("UNAUTHORIZED", "Invalid Authorization header.")

        token_hash = sha256_hex(parts[1])
        with self._lock:
            device = self._paired_device
            if device is not None and hmac.compare_digest(token_hash, device.token_sha256):
                if device.expires_at_ts is not None and time.time() > device.expires_at_ts:
                    raise make_error("TOKEN_EXPIRED", "Authentication token has expired.")
                self._last_activity_mono = time.monotonic()
                return device
            if any(hmac.compare_digest(token_hash, h) for h in self._revoked_hashes):
                raise make_error("TOKEN_REVOKED", "Authentication token has been revoked.")
            raise make_error("UNAUTHORIZED", "Invalid bearer token.")

    def revoke_current(self) -> bool:
        with self._lock:
            device = self._paired_device
            if device is None:
                return False
            self._add_revoked(device.token_sha256)
            self._paired_device = None
            self._save_state()
            return True

    def set_paused(self, paused: bool) -> None:
        with self._lock:
            self._paused = bool(paused)
            if not self._paused:
                self._last_activity_mono = time.monotonic()

    def is_paused(self, idle_timeout_minutes: int = 0) -> bool:
        with self._lock:
            if self._paused:
                return True
            if idle_timeout_minutes > 0:
                if (time.monotonic() - self._last_activity_mono) >= idle_timeout_minutes * 60:
                    self._paused = True
                    return True
            return False

    def touch_activity(self) -> None:
        with self._lock:
            self._last_activity_mono = time.monotonic()

    @staticmethod
    def build_pairing_uri(host: str, port: int, code: str, fp: str, exp: int) -> str:
        return f"dshbridge://v1?host={host}&port={port}&code={code}&fp={fp}&exp={exp}"
