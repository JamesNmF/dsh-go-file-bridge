"""bridge_win.sandbox

Seven-layer Windows/NTFS path guard plus inbox listing and outbox write helpers.

Layers
------
1. Character/length sanity on the raw relative path.
2. Segment structure (no traversal, reserved device names, depth cap).
3. Extension whitelist (hard-blocked extensions always win over configuration).
4. Resolved-path containment (``commonpath`` must stay inside the owning zone).
5. Reparse-point / symlink rejection on every existing prefix.
6. Size ceiling for reads.
7. Atomic, non-overwriting placement for writes.
"""

import ctypes
import hashlib
import os
import secrets
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final

from .audit import now_rfc3339
from .errors import BridgeError, make_error

__all__ = [
    "FORBIDDEN_EXTENSIONS",
    "RESERVED_NAMES",
    "FileSandbox",
    "atomic_move_no_overwrite",
    "is_reparse_point",
]

FORBIDDEN_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".exe",
        ".dll",
        ".sys",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".js",
        ".hta",
        ".msi",
        ".lnk",
        ".scr",
        ".reg",
        ".com",
        ".pif",
    }
)

RESERVED_NAMES: Final[frozenset[str]] = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{index}" for index in range(1, 10)}
    | {f"LPT{index}" for index in range(1, 10)}
)

MAX_REL_PATH_CHARS: Final[int] = 240
MAX_SEGMENT_CHARS: Final[int] = 120
MAX_LIST_LIMIT: Final[int] = 1000
MAX_NAME_ATTEMPTS: Final[int] = 100
FILE_ATTRIBUTE_REPARSE_POINT: Final[int] = 0x400
INVALID_FILE_ATTRIBUTES: Final[int] = 0xFFFFFFFF
ERROR_FILE_EXISTS: Final[int] = 80
ERROR_ALREADY_EXISTS: Final[int] = 183
LOCK_WINERRORS: Final[tuple[int, ...]] = (32, 33)
HASH_CHUNK_SIZE: Final[int] = 65536
FORBIDDEN_CHARS: Final[str] = '<>"|?*'
TEMP_PREFIX: Final[str] = ".tmp_"
TEMP_SUFFIX: Final[str] = ".part"


def _path_error(detail: str) -> BridgeError:
    """Build a consistently coded error for invalid relative paths."""
    return make_error("INVALID_PATH", detail)


def _is_lock_error(exc: OSError) -> bool:
    return isinstance(exc, PermissionError) or getattr(exc, "winerror", None) in LOCK_WINERRORS


def _ts_to_rfc3339(timestamp: float) -> str:
    try:
        moment = datetime.fromtimestamp(timestamp, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return now_rfc3339()
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def is_reparse_point(path: Path) -> bool:
    """Return True when ``path`` is a symlink, junction or any reparse point."""
    if os.name == "nt":
        try:
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            get_attributes = kernel32.GetFileAttributesW
            get_attributes.restype = ctypes.c_uint32
            get_attributes.argtypes = [ctypes.c_wchar_p]
            attrs = int(get_attributes(str(path)))
        except (OSError, ValueError, ctypes.ArgumentError):
            return False
        if attrs == INVALID_FILE_ATTRIBUTES:
            return False
        return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)
    try:
        return path.is_symlink()
    except OSError:
        return False


def atomic_move_no_overwrite(src: Path, dst: Path) -> bool:
    """Move ``src`` onto ``dst`` atomically, never replacing an existing ``dst``."""
    if os.name == "nt":
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        move_file_ex = kernel32.MoveFileExW
        move_file_ex.restype = ctypes.c_int
        move_file_ex.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
        if move_file_ex(str(src), str(dst), 0):
            return True
        error_code = int(kernel32.GetLastError()) or int(ctypes.get_last_error())
        if error_code in (ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS):
            return False
        raise OSError(error_code, f"MoveFileExW failed: {src} -> {dst}")

    try:
        os.link(src, dst)
    except FileExistsError:
        return False
    try:
        os.unlink(src)
    except OSError as exc:
        try:
            os.unlink(dst)
        except OSError:
            pass
        raise OSError(exc.errno or 0, f"Unable to unlink source after link: {src}") from exc
    return True


class FileSandbox:
    """Guarded view over an ``inbox``/``outbox`` pair rooted at ``root_dir``."""

    def __init__(
        self,
        root_dir: Path,
        allowed_extensions: list[str],
        max_file_bytes: int,
    ) -> None:
        if not isinstance(max_file_bytes, int) or isinstance(max_file_bytes, bool):
            raise make_error("INVALID_REQUEST", "max_file_bytes must be an integer.")
        if max_file_bytes < 1:
            raise make_error("INVALID_REQUEST", "max_file_bytes must be positive.")

        self.root_dir: Path = Path(root_dir)
        self.max_file_bytes: int = max_file_bytes
        self.inbox_dir: Path = (self.root_dir / "inbox").resolve()
        self.outbox_dir: Path = (self.root_dir / "outbox").resolve()
        self.allowed_extensions: frozenset[str] = self._normalize_extensions(allowed_extensions)
        self.created_at: str = now_rfc3339()

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def _normalize_extensions(allowed_extensions: list[str]) -> frozenset[str]:
        normalized: set[str] = set()
        for candidate in allowed_extensions or []:
            if not isinstance(candidate, str):
                continue
            ext = candidate.strip().lower()
            if not ext:
                continue
            if not ext.startswith("."):
                ext = "." + ext
            if ext in FORBIDDEN_EXTENSIONS:
                continue
            if any(ch in ext for ch in '/\\ \t'):
                continue
            if len(ext) < 2:
                continue
            normalized.add(ext)
        return frozenset(normalized)

    @staticmethod
    def _assert_within(zone_root: Path, target: Path) -> None:
        try:
            common = os.path.commonpath([str(zone_root), str(target)])
        except ValueError as exc:
            raise make_error("SANDBOX_VIOLATION", "Resolved path is not on the sandbox volume.") from exc
        if common != str(zone_root) or target == zone_root:
            raise make_error("SANDBOX_VIOLATION", "Resolved path escapes its sandbox zone.")

    def _rel_posix(self, path: Path) -> str:
        try:
            return path.relative_to(self.outbox_dir).as_posix()
        except ValueError:
            return path.name

    # -------------------------------------------------------- layers 1-3: naming

    def normalize_and_validate_rel_path(
        self,
        rel_path: str,
        max_depth: int | None = None,
    ) -> tuple[str, list[str], str]:
        if not isinstance(rel_path, str):
            raise _path_error("Path must be a string.")

        # Layer 1: raw character and length sanity.
        if not rel_path:
            raise _path_error("Path is empty.")
        if len(rel_path) > MAX_REL_PATH_CHARS:
            raise _path_error(f"Path exceeds {MAX_REL_PATH_CHARS} characters.")
        for char in rel_path:
            if ord(char) <= 0x1F:
                raise _path_error("Path contains a control character.")
            if char in FORBIDDEN_CHARS:
                raise _path_error(f"Path contains the forbidden character {char!r}.")
        if ":" in rel_path:
            raise _path_error("Path contains ':' (drive letter or alternate data stream).")

        # Layer 2: segment structure.
        if rel_path[0] in "/\\~":
            raise _path_error("Path must be relative and must not start with '/', '\\' or '~'.")
        parts: list[str] = []
        for segment in rel_path.replace("\\", "/").split("/"):
            if segment in ("", ".", ".."):
                raise _path_error("Path contains an empty, '.' or '..' segment.")
            if segment.rstrip(" .") != segment:
                raise _path_error("Path segment ends with a space or a dot.")
            if len(segment) > MAX_SEGMENT_CHARS:
                raise _path_error(f"Path segment exceeds {MAX_SEGMENT_CHARS} characters.")
            stem = segment.split(".", 1)[0].strip().upper()
            if stem in RESERVED_NAMES:
                raise _path_error("Path segment uses a reserved Windows device name.")
            parts.append(segment)
        if not parts:
            raise _path_error("Path contains no segments.")
        if max_depth is not None and (len(parts) - 1) > max_depth:
            raise _path_error(f"Path nests deeper than the allowed {max_depth} subdirectories.")

        # Layer 3: extension policy.
        ext = Path(parts[-1]).suffix.lower()
        if ext in FORBIDDEN_EXTENSIONS:
            raise make_error("EXTENSION_NOT_ALLOWED", f"Extension {ext!r} is permanently blocked.")
        if ext not in self.allowed_extensions:
            raise make_error("EXTENSION_NOT_ALLOWED", f"Extension {ext or '(none)'!r} is not allowed.")

        return "/".join(parts), parts, ext

    # ------------------------------------------------------ layer 5: reparse chain

    def check_no_reparse_chain(self, zone_root: Path, parts: list[str]) -> None:
        if is_reparse_point(self.root_dir):
            raise make_error("SANDBOX_VIOLATION", "Reparse point or symlink detected in path.")
        if is_reparse_point(zone_root):
            raise make_error("SANDBOX_VIOLATION", "Reparse point or symlink detected in path.")

        current = zone_root
        for segment in parts:
            current = current / segment
            if is_reparse_point(current):
                raise make_error("SANDBOX_VIOLATION", "Reparse point or symlink detected in path.")
            try:
                if not current.exists():
                    break
            except OSError:
                break

    # ----------------------------------------------------------- inbox read path

    def resolve_inbox_file(self, rel_path: str) -> tuple[Path, str]:
        normalized, parts, _ext = self.normalize_and_validate_rel_path(rel_path)

        # Layer 5.
        self.check_no_reparse_chain(self.inbox_dir, parts)

        # Layer 4.
        target = (self.inbox_dir / Path(*parts)).resolve(strict=False)
        self._assert_within(self.inbox_dir, target)

        if not target.exists():
            raise make_error("FILE_NOT_FOUND", f"Inbox file not found: {normalized}")
        if is_reparse_point(target):
            raise make_error("SANDBOX_VIOLATION", "Reparse point or symlink detected in path.")
        if not target.is_file():
            raise make_error("FILE_NOT_FOUND", f"Inbox path is not a regular file: {normalized}")

        # Layer 6.
        try:
            size = target.stat().st_size
        except OSError as exc:
            if _is_lock_error(exc):
                raise make_error(
                    "FILE_LOCKED", "File is currently locked by another application."
                ) from exc
            raise make_error("FILE_NOT_FOUND", f"Unable to stat inbox file: {normalized}") from exc
        if size > self.max_file_bytes:
            raise make_error(
                "FILE_TOO_LARGE",
                f"File is {size} bytes; limit is {self.max_file_bytes} bytes.",
            )

        return target, normalized

    # ------------------------------------------------------------------ listing

    def list_files(
        self,
        zone: str = "inbox",
        q: str = "",
        ext: str = "",
        limit: int = 200,
        offset: int = 0,
    ) -> tuple[int, list[dict[str, Any]]]:
        if zone not in ("inbox", "outbox", "all"):
            raise make_error("INVALID_REQUEST", "zone must be 'inbox', 'outbox' or 'all'.")

        try:
            limit_value = int(limit)
        except (TypeError, ValueError):
            raise make_error("INVALID_REQUEST", "limit must be an integer.")
        try:
            offset_value = int(offset)
        except (TypeError, ValueError):
            raise make_error("INVALID_REQUEST", "offset must be an integer.")
        limit_value = max(1, min(limit_value, MAX_LIST_LIMIT))
        offset_value = max(0, offset_value)

        ext_filter = ""
        if ext:
            if not isinstance(ext, str):
                raise make_error("EXTENSION_NOT_ALLOWED", "Extension filter must be a string.")
            candidate = ext.strip().lower()
            if candidate and not candidate.startswith("."):
                candidate = "." + candidate
            if candidate not in self.allowed_extensions:
                raise make_error("EXTENSION_NOT_ALLOWED", f"Extension {ext!r} is not allowed.")
            ext_filter = candidate

        query = q.strip().lower() if isinstance(q, str) else ""

        zones: list[tuple[str, Path]] = [("inbox", self.inbox_dir), ("outbox", self.outbox_dir)]
        if zone != "all":
            zones = [pair for pair in zones if pair[0] == zone]

        collected: list[tuple[float, dict[str, Any]]] = []
        for zone_name, zone_root in zones:
            try:
                if not zone_root.is_dir() or is_reparse_point(zone_root):
                    continue
            except OSError:
                continue

            for dirpath, dirnames, filenames in os.walk(zone_root, followlinks=False):
                dirpath_path = Path(dirpath)
                kept_dirs: list[str] = []
                for dirname in dirnames:
                    if is_reparse_point(dirpath_path / dirname):
                        continue
                    kept_dirs.append(dirname)
                dirnames[:] = kept_dirs

                for filename in filenames:
                    if filename.startswith(TEMP_PREFIX) or filename.startswith("~$"):
                        continue
                    suffix = Path(filename).suffix.lower()
                    if suffix not in self.allowed_extensions:
                        continue
                    if ext_filter and suffix != ext_filter:
                        continue

                    file_path = dirpath_path / filename
                    if is_reparse_point(file_path):
                        continue

                    try:
                        rel_path = file_path.relative_to(zone_root).as_posix()
                    except ValueError:
                        continue
                    if query and query not in rel_path.lower():
                        continue

                    try:
                        stat_result = file_path.stat()
                    except OSError:
                        continue
                    if not stat.S_ISREG(stat_result.st_mode):
                        continue

                    collected.append(
                        (
                            stat_result.st_mtime,
                            {
                                "zone": zone_name,
                                "rel_path": rel_path,
                                "name": filename,
                                "ext": suffix,
                                "bytes": int(stat_result.st_size),
                                "mtime": _ts_to_rfc3339(stat_result.st_mtime),
                            },
                        )
                    )

        collected.sort(key=lambda item: (-item[0], item[1]["rel_path"]))
        total = len(collected)
        page = [item[1] for item in collected[offset_value : offset_value + limit_value]]
        return total, page

    # ------------------------------------------------------------------ hashing

    def compute_file_sha256(self, path: Path) -> tuple[int, str]:
        hasher = hashlib.sha256()
        total = 0
        try:
            with open(path, "rb") as handle:
                while True:
                    chunk = handle.read(HASH_CHUNK_SIZE)
                    if not chunk:
                        break
                    total += len(chunk)
                    hasher.update(chunk)
        except OSError as exc:
            if _is_lock_error(exc):
                raise make_error(
                    "FILE_LOCKED", "File is currently locked by another application."
                ) from exc
            raise
        return total, hasher.hexdigest()

    # ------------------------------------------------------------ outbox writes

    def prepare_outbox_push(
        self, target_rel_path: str, content_length: int
    ) -> tuple[Path, Path, str]:
        if not isinstance(content_length, int) or isinstance(content_length, bool):
            raise make_error("INVALID_REQUEST", "content_length must be an integer.")
        if content_length < 1:
            raise make_error("INVALID_REQUEST", "content_length must be at least 1 byte.")
        if content_length > self.max_file_bytes:
            raise make_error(
                "FILE_TOO_LARGE",
                f"Payload is {content_length} bytes; limit is {self.max_file_bytes} bytes.",
            )

        # Layers 1-3.
        normalized, parts, _ext = self.normalize_and_validate_rel_path(
            target_rel_path, max_depth=3
        )

        # Free-space guard.
        try:
            free_bytes = shutil.disk_usage(self.outbox_dir).free
        except OSError:
            try:
                self.outbox_dir.mkdir(parents=True, exist_ok=True)
                free_bytes = shutil.disk_usage(self.outbox_dir).free
            except OSError as exc:
                raise make_error(
                    "INSUFFICIENT_STORAGE", "Unable to determine free space for the outbox zone."
                ) from exc
        if free_bytes < self.max_file_bytes * 4:
            raise make_error("INSUFFICIENT_STORAGE", "Not enough free space in the outbox zone.")

        # Layer 5 on whatever prefix already exists.
        self.check_no_reparse_chain(self.outbox_dir, parts)

        parent = self.outbox_dir
        for segment in parts[:-1]:
            next_dir = parent / segment
            try:
                exists = next_dir.exists()
            except OSError as exc:
                raise make_error(
                    "SANDBOX_VIOLATION", "Unable to inspect outbox directory chain."
                ) from exc
            if exists:
                if is_reparse_point(next_dir):
                    raise make_error("SANDBOX_VIOLATION", "Reparse point or symlink detected in path.")
                if not next_dir.is_dir():
                    raise make_error(
                        "SANDBOX_VIOLATION", "Outbox path component is not a directory."
                    )
            else:
                try:
                    next_dir.mkdir()
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise make_error(
                        "SANDBOX_VIOLATION", "Unable to create outbox subdirectory."
                    ) from exc
                if is_reparse_point(next_dir):
                    raise make_error("SANDBOX_VIOLATION", "Reparse point or symlink detected in path.")
            parent = next_dir

        # Layer 4.
        desired_final_path = (parent / parts[-1]).resolve(strict=False)
        self._assert_within(self.outbox_dir, desired_final_path)

        temp_part_path = parent / f"{TEMP_PREFIX}{secrets.token_hex(16)}{TEMP_SUFFIX}"
        return temp_part_path, desired_final_path, normalized

    def finalize_outbox_push(
        self, temp_part_path: Path, desired_final_path: Path
    ) -> tuple[Path, str, bool]:
        temp_path = Path(temp_part_path)
        final_path = Path(desired_final_path)

        if is_reparse_point(temp_path) or not temp_path.is_file():
            raise make_error("FILE_NOT_FOUND", "Temporary upload part is missing or invalid.")
        self._assert_within(self.outbox_dir, temp_path.resolve(strict=False))
        self._assert_within(self.outbox_dir, final_path.resolve(strict=False))

        if atomic_move_no_overwrite(temp_path, final_path):
            return final_path, self._rel_posix(final_path), False

        parent = final_path.parent
        stem = final_path.stem
        suffix = final_path.suffix
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

        candidate = parent / f"{stem}_{stamp}{suffix}"
        if atomic_move_no_overwrite(temp_path, candidate):
            return candidate, self._rel_posix(candidate), True

        for index in range(1, MAX_NAME_ATTEMPTS):
            candidate = parent / f"{stem}_{stamp}_{index:02d}{suffix}"
            if atomic_move_no_overwrite(temp_path, candidate):
                return candidate, self._rel_posix(candidate), True

        raise make_error(
            "OUTBOX_COLLISION", "Unable to allocate a unique outbox file name."
        )
