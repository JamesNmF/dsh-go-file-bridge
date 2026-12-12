"""CLI and GUI launcher for dsh-file-bridge."""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from . import DEFAULT_PORT
from .audit import AuditLogger, verify_audit_file
from .auth import AuthManager
from .config import (
    BridgeConfig,
    default_state_dir,
    ensure_root_zones,
    is_allowed_bind_ip,
    validate_root_dir,
)
from .sandbox import FileSandbox
from .server import BridgeHTTPSServer, BridgeRuntime
from .tls_cert import ensure_self_signed_cert


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dsh-file-bridge",
        description="DSH-Go LAN Controlled File Bridge (zero-AI, zero-egress).",
    )
    parser.add_argument(
        "--verify-audit",
        metavar="PATH",
        type=Path,
        default=None,
        help="Verify hash-chained audit.jsonl file. Exits 0 if valid, 1 otherwise.",
    )
    parser.add_argument(
        "--headless",
        action="store_true",
        help="Run HTTPS bridge without Tkinter GUI (requires --root).",
    )
    parser.add_argument("--root", type=Path, default=None, help="Controlled root directory.")
    parser.add_argument("--host", default="127.0.0.1", help="Private IPv4 bind address (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Bind port (default: {DEFAULT_PORT}).")
    parser.add_argument("--state-dir", type=Path, default=None, help="Override local state directory.")
    parser.add_argument(
        "--open-pair",
        action="store_true",
        help="Open a 60s pairing window immediately and print the dshbridge:// URI.",
    )
    parser.add_argument(
        "--allow-cross-subnet",
        action="store_true",
        help="Allow RFC 1918 clients from other private subnets.",
    )
    return parser


def _handle_verify_audit(path: Path) -> int:
    ok, count_or_seq, msg = verify_audit_file(path)
    if ok:
        print(f"AUDIT_VALID: {path} ({count_or_seq} records)")
        return 0
    print(f"AUDIT_INVALID: {path} (seq/line={count_or_seq}): {msg}", file=sys.stderr)
    return 1


def _handle_headless(args: argparse.Namespace) -> int:
    if args.root is None:
        print("ERROR: --root is required in --headless mode.", file=sys.stderr)
        return 2
    if not is_allowed_bind_ip(args.host):
        print(f"ERROR: --host must be RFC 1918 private IPv4 or 127.0.0.1, got: {args.host}", file=sys.stderr)
        return 2
    if not (0 <= args.port <= 65535):
        print(f"ERROR: --port out of range: {args.port}", file=sys.stderr)
        return 2

    try:
        root = validate_root_dir(args.root)
        _inbox, _outbox, logs_dir = ensure_root_zones(root)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    state_dir = args.state_dir if args.state_dir is not None else default_state_dir()
    cfg = BridgeConfig(
        root_dir=str(root),
        host=args.host,
        port=args.port,
        allow_cross_subnet=bool(args.allow_cross_subnet),
    )
    cert = ensure_self_signed_cert(state_dir, bind_ip=cfg.host)
    audit = AuditLogger(logs_dir / "audit.jsonl")
    auth = AuthManager(state_dir)
    sandbox = FileSandbox(
        root_dir=root,
        allowed_extensions=cfg.allowed_extensions,
        max_file_bytes=cfg.max_file_bytes,
    )
    runtime = BridgeRuntime(
        config=cfg,
        prefixlen=24,
        cert_bundle=cert,
        audit=audit,
        auth=auth,
        sandbox=sandbox,
    )
    server = BridgeHTTPSServer(runtime)
    server.start_in_thread()
    audit.log(
        event="SERVICE_START",
        status="ALLOW",
        reason="HEADLESS",
        extra={"host": cfg.host, "port": server.actual_port, "root_label": runtime.root_label},
    )
    print(f"BRIDGE_READY https://{cfg.host}:{server.actual_port} fp={cert.fingerprint_sha256}", flush=True)

    if args.open_pair:
        win = auth.open_pairing_window()
        uri = AuthManager.build_pairing_uri(
            cfg.host, server.actual_port, win.code, cert.fingerprint_sha256, win.expires_unix
        )
        audit.log(event="PAIR_WINDOW_OPEN", status="ALLOW", reason="CLI")
        print(f"PAIR_URI {uri}", flush=True)

    try:
        while server.is_running():
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
        audit.log(event="SERVICE_STOP", status="ALLOW", reason="SHUTDOWN")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.verify_audit is not None:
        return _handle_verify_audit(args.verify_audit)
    if args.headless:
        return _handle_headless(args)
    from .gui import run_gui
    state_dir = args.state_dir if args.state_dir is not None else default_state_dir()
    return run_gui(state_dir=state_dir)


if __name__ == "__main__":
    sys.exit(main())
