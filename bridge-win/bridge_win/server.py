"""HTTPS server for the bridge-win controlled file bridge."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from . import BRIDGE_VERSION, PROTOCOL_VERSION
from .audit import AuditLogger, now_rfc3339
from .auth import AuthManager, PairedDevice
from .config import BridgeConfig, is_peer_allowed
from .errors import BridgeError, make_error
from .sandbox import FileSandbox
from .tls_cert import CertBundle, build_server_ssl_context

_CHUNK_SIZE = 64 * 1024
_MAX_PAIR_BODY = 8 * 1024
_MAX_QUERY_TEXT = 120
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_CONTENT_LENGTH_RE = re.compile(r"^[0-9]{1,20}$")

_ROUTES: dict[str, str] = {
    "/api/v1/health": "GET",
    "/api/v1/pair": "POST",
    "/api/v1/revoke": "POST",
    "/api/v1/files": "GET",
    "/api/v1/files/pull": "GET",
    "/api/v1/files/push": "POST",
    "/api/v1/audit/recent": "GET",
}


def _parse_query(raw_query: str) -> dict[str, list[str]]:
    """Parse query string without turning '+' into space (important for filenames)."""
    out: dict[str, list[str]] = {}
    if not raw_query:
        return out
    for part in raw_query.split("&"):
        if not part:
            continue
        key, _, val = part.partition("=")
        k = unquote(key, encoding="utf-8", errors="replace")
        v = unquote(val, encoding="utf-8", errors="replace")
        out.setdefault(k, []).append(v)
    return out


def _decode_header_path(raw: str | None) -> str:
    if not raw:
        return ""
    return unquote(raw.strip(), encoding="utf-8", errors="replace")


def _ts_rfc3339(ts: float) -> str:
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="milliseconds")


class BridgeRuntime:
    """Shared thread-safe runtime state attached to the HTTPS server."""

    def __init__(
        self,
        config: BridgeConfig,
        prefixlen: int,
        cert_bundle: CertBundle,
        audit: AuditLogger,
        auth: AuthManager,
        sandbox: FileSandbox,
    ) -> None:
        self.config = config
        self.prefixlen = int(prefixlen)
        self.cert_bundle = cert_bundle
        self.audit = audit
        self.auth = auth
        self.sandbox = sandbox
        self.transfer_semaphore = threading.BoundedSemaphore(max(1, int(config.max_concurrency)))
        self._lock = threading.Lock()

    @property
    def root_label(self) -> str:
        return Path(self.config.root_dir).name if self.config.root_dir else ""

    def update_config(self, config: BridgeConfig) -> None:
        with self._lock:
            self.config = config
            self.sandbox = FileSandbox(
                root_dir=Path(config.root_dir),
                allowed_extensions=list(config.allowed_extensions),
                max_file_bytes=int(config.max_file_bytes),
            )


class BridgeRequestHandler(BaseHTTPRequestHandler):
    """Handles /api/v1 requests strictly following docs/02-api-contract.md."""

    server_version = f"BridgeWin/{BRIDGE_VERSION}"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return None

    @property
    def runtime(self) -> BridgeRuntime:
        return self.server.runtime  # type: ignore[attr-defined]

    def _peer_ip(self) -> str:
        try:
            return str(self.client_address[0])
        except (IndexError, TypeError):
            return ""

    def _parse_request_id(self) -> str | None:
        raw = self.headers.get("X-Request-Id")
        if not raw:
            return None
        val = raw.strip()
        return val if _REQUEST_ID_RE.fullmatch(val) else None

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch("PUT")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    def do_HEAD(self) -> None:  # noqa: N802
        self._dispatch("HEAD")

    def _dispatch(self, method: str) -> None:
        self._t0 = time.monotonic()
        self._req_id = self._parse_request_id()
        self._headers_sent = False
        self._device: PairedDevice | None = None
        route = ""
        try:
            peer = self._peer_ip()
            cfg = self.runtime.config
            if not is_peer_allowed(peer, cfg.host, self.runtime.prefixlen, cfg.allow_cross_subnet):
                raise make_error("SUBNET_FORBIDDEN", "Client IP is outside the allowed LAN subnet.")

            parts = urlsplit(self.path or "/")
            route = parts.path.rstrip("/") or "/"
            query = _parse_query(parts.query)

            if method == "GET" and route == "/api/v1/health":
                self._handle_health()
            elif method == "POST" and route == "/api/v1/pair":
                self._handle_pair()
            elif method == "POST" and route == "/api/v1/revoke":
                self._handle_revoke()
            elif method == "GET" and route == "/api/v1/files":
                self._handle_list_files(query)
            elif method == "GET" and route == "/api/v1/files/pull":
                self._handle_pull(query)
            elif method == "POST" and route == "/api/v1/files/push":
                self._handle_push()
            elif method == "GET" and route == "/api/v1/audit/recent":
                self._handle_audit_recent(query)
            elif route in _ROUTES:
                raise make_error("INVALID_REQUEST", f"Method {method} not allowed on {route}.")
            else:
                raise make_error("FILE_NOT_FOUND", "Unknown endpoint.")
        except BridgeError as exc:
            self._audit_error(exc, route)
            self._send_json(exc.status, exc.to_dict())
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception:
            err = make_error("INTERNAL_ERROR", "Internal server error.")
            self._audit_error(err, route)
            self._send_json(err.status, err.to_dict())

    def _duration_ms(self) -> int:
        return int((time.monotonic() - self._t0) * 1000)

    def _audit_error(self, exc: BridgeError, route: str) -> None:
        event = exc.audit_event
        if not event:
            if route == "/api/v1/files/pull":
                event = "FILE_PULL"
            elif route == "/api/v1/files/push":
                event = "FILE_PUSH"
            elif route == "/api/v1/files":
                event = "FILE_LIST"
            elif route == "/api/v1/pair":
                event = "PAIR_FAIL"
            else:
                event = "AUTH_REJECT"
        try:
            self.runtime.audit.log(
                event=event,
                status="DENY",
                reason=exc.code,
                client_ip=self._peer_ip(),
                device_id=self._device.device_id if self._device else None,
                duration_ms=self._duration_ms(),
            )
        except Exception:
            pass

    def _common_headers(self) -> None:
        self.send_header("X-Bridge-Protocol", str(PROTOCOL_VERSION))
        if self._req_id:
            self.send_header("X-Request-Id", self._req_id)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        if self._headers_sent:
            self.close_connection = True
            return
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self._common_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._headers_sent = True
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
            self.wfile.flush()

    def _require_auth(self) -> PairedDevice:
        device = self.runtime.auth.verify_bearer(self.headers.get("Authorization"))
        self._device = device
        return device

    def _require_not_paused(self) -> None:
        if self.runtime.auth.is_paused(self.runtime.config.idle_timeout_minutes):
            raise make_error("SERVICE_PAUSED", "Bridge service is currently paused.")

    def _read_json_body(self, max_bytes: int) -> dict[str, Any]:
        raw_len = (self.headers.get("Content-Length") or "").strip()
        if not raw_len:
            return {}
        if not _CONTENT_LENGTH_RE.fullmatch(raw_len):
            raise make_error("INVALID_REQUEST", "Invalid Content-Length.")
        length = int(raw_len)
        if length > max_bytes:
            raise make_error("FILE_TOO_LARGE", "Request body too large.")
        if length == 0:
            return {}
        data = self.rfile.read(length)
        if len(data) != length:
            raise make_error("INVALID_REQUEST", "Truncated request body.")
        try:
            obj = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise make_error("INVALID_REQUEST", "Invalid JSON payload.") from exc
        if not isinstance(obj, dict):
            raise make_error("INVALID_REQUEST", "JSON object expected.")
        return obj

    @staticmethod
    def _q_one(query: dict[str, list[str]], key: str) -> str:
        vals = query.get(key)
        return vals[0] if vals else ""

    @staticmethod
    def _q_int(query: dict[str, list[str]], key: str, default: int, lo: int, hi: int) -> int:
        raw = query.get(key, [""])[0].strip()
        if not raw:
            return default
        try:
            val = int(raw, 10)
        except ValueError as exc:
            raise make_error("INVALID_REQUEST", f"Invalid integer parameter: {key}") from exc
        if val < lo or val > hi:
            raise make_error("INVALID_REQUEST", f"Parameter {key} out of range [{lo}, {hi}].")
        return val

    # ---- Endpoints ----

    def _handle_health(self) -> None:
        rt = self.runtime
        paused = rt.auth.is_paused(rt.config.idle_timeout_minutes)
        self._send_json(
            200,
            {
                "protocol_version": PROTOCOL_VERSION,
                "bridge_version": BRIDGE_VERSION,
                "status": "paused" if paused else "ready",
                "paired": rt.auth.is_paired(),
                "pairing_window_open": rt.auth.is_pairing_open(),
                "root_label": rt.root_label,
                "max_file_bytes": int(rt.config.max_file_bytes),
                "allowed_extensions": sorted(rt.sandbox.allowed_extensions),
                "server_time": now_rfc3339(),
            },
        )

    def _handle_pair(self) -> None:
        body = self._read_json_body(_MAX_PAIR_BODY)
        code = body.get("code")
        device_id = body.get("device_id")
        device_name = body.get("device_name")
        if not isinstance(code, str) or not isinstance(device_id, str) or not isinstance(device_name, str):
            raise make_error("INVALID_REQUEST", "code, device_id, and device_name are required strings.")

        config = self.runtime.config
        token, device = self.runtime.auth.pair(
            code=code.strip(),
            device_id=device_id.strip(),
            device_name=device_name.strip(),
            ttl_days=None if config.persistent_pairing else config.token_ttl_days,
        )
        self.runtime.audit.log(
            event="PAIR_SUCCESS",
            status="ALLOW",
            reason="OK",
            client_ip=self._peer_ip(),
            device_id=device.device_id,
            duration_ms=self._duration_ms(),
            extra={"device_name": device.device_name, "token_expires_at": device.expires_at},
        )
        self._send_json(
            200,
            {
                "token": token,
                "token_expires_at": device.expires_at,
                "device_id": device.device_id,
                "root_label": self.runtime.root_label,
                "max_file_bytes": int(self.runtime.config.max_file_bytes),
                "allowed_extensions": sorted(self.runtime.sandbox.allowed_extensions),
            },
        )

    def _handle_revoke(self) -> None:
        device = self._require_auth()
        self.runtime.auth.revoke_current()
        self.runtime.audit.log(
            event="TOKEN_REVOKE",
            status="ALLOW",
            reason="OK",
            client_ip=self._peer_ip(),
            device_id=device.device_id,
            duration_ms=self._duration_ms(),
        )
        self._send_json(200, {"revoked": True, "ts": now_rfc3339()})

    def _handle_list_files(self, query: dict[str, list[str]]) -> None:
        device = self._require_auth()
        self._require_not_paused()

        zone = (self._q_one(query, "zone") or "inbox").strip().lower()
        if zone not in ("inbox", "outbox", "all"):
            raise make_error("INVALID_REQUEST", "zone must be inbox, outbox, or all.")
        q = self._q_one(query, "q")
        if len(q) > _MAX_QUERY_TEXT:
            raise make_error("INVALID_REQUEST", f"q exceeds {_MAX_QUERY_TEXT} characters.")
        ext = self._q_one(query, "ext").strip()
        limit = self._q_int(query, "limit", 200, 1, 1000)
        offset = self._q_int(query, "offset", 0, 0, 10**9)

        total, items = self.runtime.sandbox.list_files(
            zone=zone, q=q, ext=ext, limit=limit, offset=offset
        )
        self.runtime.audit.log(
            event="FILE_LIST",
            status="ALLOW",
            reason="OK",
            client_ip=self._peer_ip(),
            device_id=device.device_id,
            zone=zone,
            duration_ms=self._duration_ms(),
            extra={"total": total, "returned": len(items)},
        )
        self._send_json(
            200,
            {
                "zone": zone,
                "root_label": self.runtime.root_label,
                "total": total,
                "limit": limit,
                "offset": offset,
                "items": items,
            },
        )

    def _handle_pull(self, query: dict[str, list[str]]) -> None:
        device = self._require_auth()
        self._require_not_paused()

        raw_path = self._q_one(query, "path")
        if not raw_path:
            raise make_error("INVALID_PATH", "path query parameter is required.")

        if not self.runtime.transfer_semaphore.acquire(blocking=False):
            raise make_error("CONCURRENCY_LIMIT", "Too many concurrent file transfers.")
        try:
            target, norm_rel = self.runtime.sandbox.resolve_inbox_file(raw_path)
            size, file_sha = self.runtime.sandbox.compute_file_sha256(target)
            mtime_str = _ts_rfc3339(target.stat().st_mtime)

            self.send_response(200)
            self._common_headers()
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.send_header("X-File-Zone", "inbox")
            self.send_header("X-File-Path", quote(norm_rel, safe="/"))
            self.send_header("X-File-SHA256", file_sha)
            self.send_header("X-File-Mtime", mtime_str)
            self.send_header("Cache-Control", "no-store")
            self._headers_sent = True
            self.end_headers()

            if self.command != "HEAD":
                remaining = size
                with target.open("rb") as fh:
                    while remaining > 0:
                        chunk = fh.read(min(_CHUNK_SIZE, remaining))
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        remaining -= len(chunk)
                self.wfile.flush()

            self.runtime.audit.log(
                event="FILE_PULL",
                status="ALLOW",
                reason="OK",
                client_ip=self._peer_ip(),
                device_id=device.device_id,
                zone="inbox",
                rel_path=norm_rel,
                bytes_count=size,
                file_sha256=file_sha,
                duration_ms=self._duration_ms(),
            )
        finally:
            self.runtime.transfer_semaphore.release()

    def _handle_push(self) -> None:
        device = self._require_auth()
        self._require_not_paused()

        te = (self.headers.get("Transfer-Encoding") or "").strip().lower()
        if te and te != "identity":
            self.close_connection = True
            raise make_error("INVALID_REQUEST", "Transfer-Encoding: chunked is not supported.")

        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/octet-stream":
            self.close_connection = True
            raise make_error("INVALID_REQUEST", "Content-Type must be application/octet-stream.")

        raw_len = (self.headers.get("Content-Length") or "").strip()
        if not _CONTENT_LENGTH_RE.fullmatch(raw_len):
            self.close_connection = True
            raise make_error("INVALID_REQUEST", "Valid Content-Length header is required.")
        length = int(raw_len)

        target_name = _decode_header_path(self.headers.get("X-Target-Name"))
        if not target_name:
            self.close_connection = True
            raise make_error("INVALID_PATH", "X-Target-Name header is required.")

        expected_sha = (self.headers.get("X-File-SHA256") or "").strip().lower()
        if not _SHA256_RE.fullmatch(expected_sha):
            self.close_connection = True
            raise make_error("INVALID_REQUEST", "X-File-SHA256 must be 64 hex characters.")

        source_path = _decode_header_path(self.headers.get("X-Source-Path")) or None

        if not self.runtime.transfer_semaphore.acquire(blocking=False):
            self.close_connection = True
            raise make_error("CONCURRENCY_LIMIT", "Too many concurrent file transfers.")

        temp_part: Path | None = None
        completed = False
        try:
            temp_part, desired_final, norm_requested = self.runtime.sandbox.prepare_outbox_push(
                target_rel_path=target_name,
                content_length=length,
            )
            hasher = hashlib.sha256()
            remaining = length
            with temp_part.open("wb") as fh:
                while remaining > 0:
                    chunk = self.rfile.read(min(_CHUNK_SIZE, remaining))
                    if not chunk:
                        raise make_error("INVALID_REQUEST", "Request body truncated before Content-Length.")
                    fh.write(chunk)
                    hasher.update(chunk)
                    remaining -= len(chunk)
                fh.flush()
                os.fsync(fh.fileno())

            actual_sha = hasher.hexdigest().lower()
            if not hmac.compare_digest(actual_sha, expected_sha):
                raise make_error("CHECKSUM_MISMATCH", "Uploaded file SHA-256 does not match X-File-SHA256.")

            _saved_path, saved_rel, renamed = self.runtime.sandbox.finalize_outbox_push(
                temp_part, desired_final
            )
            completed = True
        finally:
            if not completed:
                self.close_connection = True
                if temp_part is not None:
                    try:
                        temp_part.unlink(missing_ok=True)
                    except OSError:
                        pass
            self.runtime.transfer_semaphore.release()

        record = self.runtime.audit.log(
            event="FILE_PUSH",
            status="ALLOW",
            reason="OK",
            client_ip=self._peer_ip(),
            device_id=device.device_id,
            zone="outbox",
            rel_path=saved_rel,
            bytes_count=length,
            file_sha256=actual_sha,
            duration_ms=self._duration_ms(),
            extra={"source_path": source_path, "renamed": renamed} if source_path else {"renamed": renamed},
        )
        self._send_json(
            201,
            {
                "zone": "outbox",
                "requested_path": norm_requested,
                "saved_path": saved_rel,
                "renamed": renamed,
                "bytes": length,
                "file_sha256": actual_sha,
                "audit_seq": record["seq"],
                "saved_at": now_rfc3339(),
            },
        )

    def _handle_audit_recent(self, query: dict[str, list[str]]) -> None:
        self._require_auth()
        limit = self._q_int(query, "limit", 20, 1, 100)
        items = self.runtime.audit.recent(limit=limit)
        self._send_json(200, {"items": items})


class _BridgeHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], runtime: BridgeRuntime) -> None:
        self.runtime = runtime
        super().__init__(server_address, BridgeRequestHandler)


class BridgeHTTPSServer:
    """TLS 1.2+ HTTPS server wrapper around _BridgeHTTPServer."""

    def __init__(self, runtime: BridgeRuntime, host: str | None = None, port: int | None = None) -> None:
        bind_host = host if host is not None else runtime.config.host
        bind_port = int(port if port is not None else runtime.config.port)
        self.runtime = runtime
        self._httpd = _BridgeHTTPServer((bind_host, bind_port), runtime)
        context = build_server_ssl_context(runtime.cert_bundle)
        self._httpd.socket = context.wrap_socket(self._httpd.socket, server_side=True)
        self._thread: threading.Thread | None = None

    @property
    def actual_port(self) -> int:
        return int(self._httpd.server_address[1])

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start_in_thread(self) -> threading.Thread:
        if self._thread is not None and self._thread.is_alive():
            return self._thread
        t = threading.Thread(target=self._serve, name="bridge-win-https", daemon=True)
        self._thread = t
        t.start()
        return t

    def _serve(self) -> None:
        try:
            self._httpd.serve_forever(poll_interval=0.2)
        except OSError:
            pass

    def stop(self) -> None:
        t = self._thread
        try:
            self._httpd.shutdown()
        except Exception:
            pass
        try:
            self._httpd.server_close()
        except Exception:
            pass
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=5.0)
        self._thread = None
