"""Configuration, root directory validation, and RFC 1918 LAN checks for bridge_win."""

from __future__ import annotations

import ctypes
import ipaddress
import json
import os
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import DEFAULT_ALLOWED_EXTENSIONS, DEFAULT_MAX_FILE_BYTES, DEFAULT_PORT

FILE_ATTRIBUTE_REPARSE_POINT = 0x400
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
DRIVE_REMOTE = 4


def default_state_dir() -> Path:
    """Return the local state directory outside the shared root."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / "DSHFileBridge"
    return Path.home() / ".local" / "share" / "DSHFileBridge"


@dataclass
class BridgeConfig:
    root_dir: str = ""
    host: str = ""
    port: int = DEFAULT_PORT
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    allowed_extensions: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED_EXTENSIONS))
    idle_timeout_minutes: int = 60
    allow_cross_subnet: bool = False
    max_concurrency: int = 2
    token_ttl_days: int = 7
    persistent_pairing: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "root_dir": self.root_dir,
            "host": self.host,
            "port": int(self.port),
            "max_file_bytes": int(self.max_file_bytes),
            "allowed_extensions": list(self.allowed_extensions),
            "idle_timeout_minutes": int(self.idle_timeout_minutes),
            "allow_cross_subnet": bool(self.allow_cross_subnet),
            "max_concurrency": int(self.max_concurrency),
            "token_ttl_days": int(self.token_ttl_days),
            "persistent_pairing": self.persistent_pairing,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BridgeConfig":
        if not isinstance(data, dict):
            return cls()
        raw_exts = data.get("allowed_extensions")
        if isinstance(raw_exts, list) and all(isinstance(x, str) for x in raw_exts):
            exts = list(raw_exts)
        else:
            exts = list(DEFAULT_ALLOWED_EXTENSIONS)
        return cls(
            root_dir=str(data.get("root_dir", "") or ""),
            host=str(data.get("host", "") or ""),
            port=int(data.get("port", DEFAULT_PORT) or DEFAULT_PORT),
            max_file_bytes=int(data.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES) or DEFAULT_MAX_FILE_BYTES),
            allowed_extensions=exts,
            idle_timeout_minutes=int(data.get("idle_timeout_minutes", 60)),
            allow_cross_subnet=bool(data.get("allow_cross_subnet", False)),
            max_concurrency=max(1, int(data.get("max_concurrency", 2) or 2)),
            token_ttl_days=max(1, int(data.get("token_ttl_days", 7) or 7)),
            persistent_pairing=data.get("persistent_pairing") is True,
        )


class ConfigStore:
    """Persists BridgeConfig in state_dir/config.json via atomic replace."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = Path(state_dir)
        self.config_path = self.state_dir / "config.json"

    def load(self) -> BridgeConfig:
        try:
            raw = self.config_path.read_text(encoding="utf-8")
            data = json.loads(raw)
            return BridgeConfig.from_dict(data)
        except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError):
            return BridgeConfig()

    def save(self, cfg: BridgeConfig) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.config_path.with_name(self.config_path.name + ".tmp")
        tmp.write_text(
            json.dumps(cfg.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        os.replace(tmp, self.config_path)


def _is_reparse(path: Path) -> bool:
    if os.name == "nt":
        try:
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            fn = kernel32.GetFileAttributesW
            fn.restype = ctypes.c_uint32
            fn.argtypes = [ctypes.c_wchar_p]
            attrs = int(fn(str(path)))
            if attrs == INVALID_FILE_ATTRIBUTES:
                return False
            return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)
        except (OSError, ValueError, ctypes.ArgumentError):
            return False
    return path.is_symlink()


def _is_remote_drive(path: Path) -> bool:
    if os.name != "nt":
        return False
    drive = path.drive
    if not drive or not drive.endswith(":"):
        return False
    try:
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        fn = kernel32.GetDriveTypeW
        fn.restype = ctypes.c_uint32
        fn.argtypes = [ctypes.c_wchar_p]
        return int(fn(drive + "\\")) == DRIVE_REMOTE
    except (OSError, ValueError, ctypes.ArgumentError):
        return False


def validate_root_dir(path_str: str | Path) -> Path:
    """Validate that the selected shared root directory complies with security rules."""
    raw = str(path_str or "").strip()
    if not raw:
        raise ValueError("Controlled root directory must not be empty.")
    if raw.startswith("\\\\") or raw.startswith("//"):
        raise ValueError("UNC network paths are not allowed as controlled root.")

    candidate = Path(raw)
    if not candidate.exists():
        raise ValueError(f"Directory does not exist: {raw}")
    if _is_reparse(candidate):
        raise ValueError("Symlinks and NTFS junctions are not allowed as controlled root.")
    if not candidate.is_dir():
        raise ValueError(f"Path is not a directory: {raw}")

    resolved = candidate.resolve(strict=True)
    if str(resolved).startswith("\\\\"):
        raise ValueError("UNC network paths are not allowed as controlled root.")
    if _is_remote_drive(resolved):
        raise ValueError("Mapped network drives are not allowed as controlled root.")
    if resolved.parent == resolved:
        raise ValueError("Drive root directories (e.g. C:\\, D:\\) are not allowed.")

    if os.name == "nt":
        norm = os.path.normcase(str(resolved))
        blocked_prefixes: list[str] = []
        for env_key in ("SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
            val = os.environ.get(env_key)
            if val:
                blocked_prefixes.append(os.path.normcase(str(Path(val).resolve())))
        for prefix in blocked_prefixes:
            if norm == prefix or norm.startswith(prefix + os.sep):
                raise ValueError("Windows system directories cannot be used as controlled root.")

        user_profile = os.environ.get("USERPROFILE")
        if user_profile:
            up_norm = os.path.normcase(str(Path(user_profile).resolve()))
            if norm == up_norm:
                raise ValueError("Top-level USERPROFILE directory cannot be used directly; choose a dedicated subfolder.")

    return resolved


def ensure_root_zones(root_dir: Path) -> tuple[Path, Path, Path]:
    """Ensure inbox, outbox, and logs subdirectories exist under root_dir."""
    root = Path(root_dir).resolve()
    inbox = root / "inbox"
    outbox = root / "outbox"
    logs = root / "logs"
    for zone in (inbox, outbox, logs):
        zone.mkdir(parents=True, exist_ok=True)
        if _is_reparse(zone):
            raise ValueError(f"Zone directory cannot be a symlink or junction: {zone}")
    return inbox, outbox, logs


_RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


def is_rfc1918_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str.strip())
    except (ValueError, AttributeError):
        return False
    return any(addr in net for net in _RFC1918_NETWORKS)


def is_allowed_bind_ip(ip_str: str) -> bool:
    text = (ip_str or "").strip()
    if text == "127.0.0.1":
        return True
    return is_rfc1918_ip(text)


@dataclass(frozen=True)
class NetworkInterfaceInfo:
    ip: str
    prefixlen: int
    name: str


def list_private_ipv4_interfaces() -> list[NetworkInterfaceInfo]:
    """Enumerate local RFC 1918 IPv4 addresses completely offline."""
    seen: dict[str, NetworkInterfaceInfo] = {}
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
    except OSError:
        infos = []
    for entry in infos:
        sockaddr = entry[4]
        if not sockaddr:
            continue
        ip = str(sockaddr[0])
        if is_rfc1918_ip(ip) and ip not in seen:
            seen[ip] = NetworkInterfaceInfo(ip=ip, prefixlen=24, name=f"LAN ({ip})")
    return sorted(seen.values(), key=lambda x: x.ip)


def is_peer_allowed(
    peer_ip: str,
    bind_ip: str,
    prefixlen: int = 24,
    allow_cross_subnet: bool = False,
) -> bool:
    """Verify peer IP belongs to RFC 1918 private LAN (and same subnet unless cross-subnet enabled)."""
    try:
        peer_addr = ipaddress.IPv4Address((peer_ip or "").strip())
        bind_addr = ipaddress.IPv4Address((bind_ip or "").strip())
    except ValueError:
        return False

    if str(bind_addr) == "127.0.0.1":
        return str(peer_addr) == "127.0.0.1"

    if peer_addr == bind_addr:
        return True
    if not is_rfc1918_ip(str(peer_addr)):
        return False
    if allow_cross_subnet:
        return True

    net = ipaddress.IPv4Network(f"{bind_addr}/{int(prefixlen)}", strict=False)
    return peer_addr in net
