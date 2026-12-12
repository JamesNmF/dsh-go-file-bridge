"""Security, sandbox, audit-chain, and HTTPS end-to-end tests for bridge_win."""

from __future__ import annotations

import ast
import hashlib
import http.client
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

ROOT_PKG_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_PKG_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_PKG_DIR))

from bridge_win.audit import AuditLogger, verify_audit_file
from bridge_win.auth import AuthManager
from bridge_win.cli import main as cli_main
from bridge_win.config import (
    BridgeConfig,
    ensure_root_zones,
    is_allowed_bind_ip,
    is_peer_allowed,
    is_rfc1918_ip,
    validate_root_dir,
)
from bridge_win.errors import BridgeError
from bridge_win.sandbox import FileSandbox
from bridge_win.server import BridgeHTTPSServer, BridgeRuntime
from bridge_win.tls_cert import ensure_self_signed_cert


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that enforces exact DER SHA-256 certificate pinning."""

    def __init__(self, host: str, port: int, expected_fp: str) -> None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        super().__init__(host, port, context=ctx, timeout=10)
        self._expected_fp = expected_fp.lower()

    def connect(self) -> None:
        super().connect()
        der = self.sock.getpeercert(binary_form=True)
        actual_fp = hashlib.sha256(der).hexdigest().lower()
        if actual_fp != self._expected_fp:
            self.close()
            raise ssl.SSLError(f"Certificate fingerprint mismatch: {actual_fp} != {self._expected_fp}")


class TestBridgeWin(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="bridge_win_test_"))
        self.root_dir = self.tmp / "FinanceShare"
        self.root_dir.mkdir()
        self.state_dir = self.tmp / "state"
        self.inbox, self.outbox, self.logs = ensure_root_zones(self.root_dir)

        self.cfg = BridgeConfig(
            root_dir=str(self.root_dir),
            host="127.0.0.1",
            port=0,
            max_file_bytes=2 * 1024 * 1024,
            allowed_extensions=[".xlsx", ".docx", ".csv"],
            idle_timeout_minutes=60,
            allow_cross_subnet=False,
            max_concurrency=2,
        )
        self.cert = ensure_self_signed_cert(self.state_dir, bind_ip="127.0.0.1")
        self.audit = AuditLogger(self.logs / "audit.jsonl")
        self.auth = AuthManager(self.state_dir)
        self.sandbox = FileSandbox(
            root_dir=self.root_dir,
            allowed_extensions=self.cfg.allowed_extensions,
            max_file_bytes=self.cfg.max_file_bytes,
        )
        self.runtime = BridgeRuntime(
            config=self.cfg,
            prefixlen=24,
            cert_bundle=self.cert,
            audit=self.audit,
            auth=self.auth,
            sandbox=self.sandbox,
        )
        self.server = BridgeHTTPSServer(self.runtime, host="127.0.0.1", port=0)
        self.server.start_in_thread()
        self.port = self.server.actual_port

    def tearDown(self) -> None:
        self.server.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _req(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        fp: str | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = _PinnedHTTPSConnection("127.0.0.1", self.port, fp or self.cert.fingerprint_sha256)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, data
        finally:
            conn.close()

    def _pair_device(self, device_id: str = "dshgo-android-test01", name: str = "Pixel Test") -> str:
        return self._pair_device_result(device_id, name)["token"]

    def _pair_device_result(self, device_id: str = "dshgo-android-test01", name: str = "Pixel Test") -> dict:
        win = self.auth.open_pairing_window()
        payload = json.dumps({"code": win.code, "device_id": device_id, "device_name": name}).encode("utf-8")
        status, _, data = self._req(
            "POST",
            "/api/v1/pair",
            body=payload,
            headers={"Content-Type": "application/json", "Content-Length": str(len(payload))},
        )
        self.assertEqual(status, 200, data)
        return json.loads(data)

    def test_01_ast_security_gate(self) -> None:
        pkg_dir = ROOT_PKG_DIR / "bridge_win"
        bad_imports = {"urllib.request", "http.client", "requests", "httpx", "openai", "anthropic", "subprocess", "onnxruntime"}
        bad_builtin_calls = {"eval", "exec", "compile"}
        bad_attr_calls = {"system", "popen", "import_module"}
        issues = []
        for py_file in sorted(pkg_dir.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name in bad_imports or alias.name.split(".")[0] in {"requests", "httpx", "openai", "anthropic", "subprocess"}:
                            issues.append((py_file.name, f"import {alias.name}"))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module in bad_imports or node.module.split(".")[0] in {"requests", "httpx", "openai", "anthropic", "subprocess"}:
                        issues.append((py_file.name, f"from {node.module}"))
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name) and node.func.id in bad_builtin_calls:
                        issues.append((py_file.name, f"call {node.func.id}"))
                    elif isinstance(node.func, ast.Attribute) and node.func.attr in bad_attr_calls:
                        issues.append((py_file.name, f"attr {node.func.attr}"))
                    elif (
                        isinstance(node.func, ast.Attribute)
                        and node.func.attr == "compile"
                        and not (isinstance(node.func.value, ast.Name) and node.func.value.id == "re")
                    ):
                        issues.append((py_file.name, "non-re compile"))
        self.assertEqual(issues, [], f"AST security gate violations: {issues}")

    def test_02_config_and_network_boundaries(self) -> None:
        self.assertTrue(is_rfc1918_ip("192.168.1.50"))
        self.assertTrue(is_rfc1918_ip("10.0.0.1"))
        self.assertTrue(is_rfc1918_ip("172.16.5.2"))
        self.assertFalse(is_rfc1918_ip("8.8.8.8"))
        self.assertTrue(is_allowed_bind_ip("127.0.0.1"))
        self.assertFalse(is_allowed_bind_ip("0.0.0.0"))
        self.assertTrue(is_peer_allowed("192.168.1.20", "192.168.1.10", 24, False))
        self.assertFalse(is_peer_allowed("192.168.2.20", "192.168.1.10", 24, False))
        self.assertTrue(is_peer_allowed("192.168.2.20", "192.168.1.10", 24, True))
        self.assertFalse(is_peer_allowed("8.8.8.8", "192.168.1.10", 24, True))

        with self.assertRaises(ValueError):
            validate_root_dir("C:\\")
        with self.assertRaises(ValueError):
            validate_root_dir("\\\\server\\share")
        if os.name == "nt" and os.environ.get("WINDIR"):
            with self.assertRaises(ValueError):
                validate_root_dir(os.environ["WINDIR"])

    def test_03_tls_pinning_and_health(self) -> None:
        with self.assertRaises(ssl.SSLError):
            self._req("GET", "/api/v1/health", fp="0" * 64)

        status, headers, data = self._req("GET", "/api/v1/health", headers={"X-Request-Id": "req-01"})
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("x-bridge-protocol"), "1")
        self.assertEqual(headers.get("x-request-id"), "req-01")
        body = json.loads(data)
        self.assertEqual(body["root_label"], "FinanceShare")
        self.assertNotIn(":\\", json.dumps(body))
        self.assertEqual(body["status"], "ready")
        self.assertFalse(body["paired"])

    def test_04_pairing_lockout_and_revoke(self) -> None:
        # Pairing disabled by default
        payload = json.dumps({"code": "123456", "device_id": "dshgo-dev-0001", "device_name": "Phone"}).encode()
        status, _, data = self._req("POST", "/api/v1/pair", body=payload, headers={"Content-Type": "application/json", "Content-Length": str(len(payload))})
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(data)["error"]["code"], "PAIRING_DISABLED")

        # 5 wrong attempts trigger 429 lockout
        win = self.auth.open_pairing_window()
        wrong_code = "000000" if win.code != "000000" else "999999"
        bad_payload = json.dumps({"code": wrong_code, "device_id": "dshgo-dev-0001", "device_name": "Phone"}).encode()
        for attempt in range(4):
            st, _, dt = self._req("POST", "/api/v1/pair", body=bad_payload, headers={"Content-Type": "application/json", "Content-Length": str(len(bad_payload))})
            self.assertEqual(st, 403, f"attempt {attempt}: {dt}")
        st5, _, dt5 = self._req("POST", "/api/v1/pair", body=bad_payload, headers={"Content-Type": "application/json", "Content-Length": str(len(bad_payload))})
        self.assertEqual(st5, 429)
        self.assertEqual(json.loads(dt5)["error"]["code"], "PAIRING_LOCKED")
        self.assertGreater(json.loads(dt5)["error"]["retry_after_sec"], 0)

        # Reset lockout for revoke test
        self.auth._lockout_until = 0.0
        tok = self._pair_device()
        st, _, _ = self._req("POST", "/api/v1/revoke", body=b"{}", headers={"Authorization": f"Bearer {tok}", "Content-Length": "2"})
        self.assertEqual(st, 200)
        st2, _, dt2 = self._req("GET", "/api/v1/files", headers={"Authorization": f"Bearer {tok}"})
        self.assertEqual(st2, 401)
        self.assertEqual(json.loads(dt2)["error"]["code"], "TOKEN_REVOKED")

    def test_persistent_pairing_survives_restart_and_remains_revocable(self) -> None:
        finite_token = self._pair_device()
        finite = self.auth.get_paired_device()
        self.assertIsNotNone(finite.expires_at_ts)
        with patch("bridge_win.auth.time.time", return_value=finite.expires_at_ts + 1):
            with self.assertRaisesRegex(BridgeError, "expired"):
                AuthManager(self.state_dir).verify_bearer(f"Bearer {finite_token}")

        self.assertFalse(BridgeConfig.from_dict({}).persistent_pairing)
        self.cfg.persistent_pairing = True
        self.assertTrue(BridgeConfig.from_dict(self.cfg.to_dict()).persistent_pairing)
        long_pair = self._pair_device_result()
        self.assertIsNone(long_pair["token_expires_at"])
        header = f"Bearer {long_pair['token']}"
        reloaded = AuthManager(self.state_dir)
        with patch("bridge_win.auth.time.time", return_value=finite.expires_at_ts + 1):
            self.assertIsNone(reloaded.verify_bearer(header).expires_at_ts)
        with self.assertRaisesRegex(BridgeError, "revoked"):
            reloaded.verify_bearer(f"Bearer {finite_token}")
        self.assertTrue(reloaded.revoke_current())
        with self.assertRaisesRegex(BridgeError, "revoked"):
            AuthManager(self.state_dir).verify_bearer(header)

    def test_05_list_pull_push_non_overwrite_and_pause(self) -> None:
        tok = self._pair_device()
        auth_h = {"Authorization": f"Bearer {tok}"}

        sub = self.inbox / "2026-11"
        sub.mkdir()
        src_bytes = b"PK\x03\x04fake-xlsx-content-chinese-test-12345"
        src_file = sub / "部门报销明细.xlsx"
        src_file.write_bytes(src_bytes)
        src_sha = hashlib.sha256(src_bytes).hexdigest()
        # Noise files that must be hidden
        (sub / "~$部门报销明细.xlsx").write_bytes(b"lock")
        (sub / ".tmp_abc.part").write_bytes(b"part")
        (sub / "malware.exe").write_bytes(b"MZ")

        # List
        st, _, data = self._req("GET", "/api/v1/files?zone=inbox", headers=auth_h)
        self.assertEqual(st, 200)
        items = json.loads(data)["items"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["rel_path"], "2026-11/部门报销明细.xlsx")

        # Pull
        qpath = quote("2026-11/部门报销明细.xlsx", safe="/")
        st, hdrs, pulled = self._req("GET", f"/api/v1/files/pull?path={qpath}", headers=auth_h)
        self.assertEqual(st, 200)
        self.assertEqual(pulled, src_bytes)
        self.assertEqual(hdrs["x-file-sha256"], src_sha)
        # Verify inbox file untouched
        self.assertEqual(hashlib.sha256(src_file.read_bytes()).hexdigest(), src_sha)

        # Push valid
        out_bytes_1 = b"PK\x03\x04result-v1"
        out_sha_1 = hashlib.sha256(out_bytes_1).hexdigest()
        push_headers = {
            **auth_h,
            "Content-Type": "application/octet-stream",
            "Content-Length": str(len(out_bytes_1)),
            "X-Target-Name": quote("2026-11/报销汇总.xlsx", safe="/"),
            "X-File-SHA256": out_sha_1,
            "X-Source-Path": qpath,
        }
        st, _, data = self._req("POST", "/api/v1/files/push", body=out_bytes_1, headers=push_headers)
        self.assertEqual(st, 201, data)
        res1 = json.loads(data)
        self.assertFalse(res1["renamed"])
        self.assertEqual(res1["saved_path"], "2026-11/报销汇总.xlsx")

        # Push same filename again -> must NOT overwrite, must auto-rename
        out_bytes_2 = b"PK\x03\x04result-v2-different"
        out_sha_2 = hashlib.sha256(out_bytes_2).hexdigest()
        push_headers["Content-Length"] = str(len(out_bytes_2))
        push_headers["X-File-SHA256"] = out_sha_2
        st, _, data = self._req("POST", "/api/v1/files/push", body=out_bytes_2, headers=push_headers)
        self.assertEqual(st, 201, data)
        res2 = json.loads(data)
        self.assertTrue(res2["renamed"])
        self.assertNotEqual(res2["saved_path"], "2026-11/报销汇总.xlsx")
        # First file content must still be intact
        self.assertEqual((self.outbox / "2026-11" / "报销汇总.xlsx").read_bytes(), out_bytes_1)
        self.assertEqual((self.outbox / res2["saved_path"]).read_bytes(), out_bytes_2)

        # Push checksum mismatch -> 422 and no .part leftover
        push_headers["X-File-SHA256"] = "f" * 64
        st, _, data = self._req("POST", "/api/v1/files/push", body=out_bytes_2, headers=push_headers)
        self.assertEqual(st, 422)
        self.assertEqual(json.loads(data)["error"]["code"], "CHECKSUM_MISMATCH")
        leftovers = list(self.outbox.rglob("*.part"))
        self.assertEqual(leftovers, [])

        # Pause kill switch -> 503 SERVICE_PAUSED
        self.auth.set_paused(True)
        st, _, data = self._req("GET", "/api/v1/files", headers=auth_h)
        self.assertEqual(st, 503)
        self.assertEqual(json.loads(data)["error"]["code"], "SERVICE_PAUSED")

    def test_06_sandbox_traversal_ads_and_ntfs_junction(self) -> None:
        tok = self._pair_device()
        auth_h = {"Authorization": f"Bearer {tok}"}

        bad_paths = [
            "../../Windows/win.ini",
            "report.xlsx:secret",
            "C:/Windows/win.ini",
            "CON.xlsx",
            "evil.exe",
            "notes.png",
        ]
        for bp in bad_paths:
            st, _, dt = self._req("GET", f"/api/v1/files/pull?path={quote(bp, safe='')}", headers=auth_h)
            self.assertIn(st, (400, 403), f"path {bp} returned {st}: {dt}")

        # NTFS Junction escape test on Windows
        if os.name == "nt":
            outside = self.tmp / "outside_secret"
            outside.mkdir()
            (outside / "leak.xlsx").write_bytes(b"TOP_SECRET")
            junc = self.inbox / "escape_dir"
            subprocess.run(["cmd", "/c", "mklink", "/J", str(junc), str(outside)], check=True, capture_output=True)
            try:
                # Must not appear in list
                st, _, data = self._req("GET", "/api/v1/files?zone=inbox", headers=auth_h)
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(data)["items"], [])
                # Must be blocked on pull
                st, _, data = self._req("GET", "/api/v1/files/pull?path=escape_dir/leak.xlsx", headers=auth_h)
                self.assertEqual(st, 403)
                self.assertEqual(json.loads(data)["error"]["code"], "SANDBOX_VIOLATION")
            finally:
                subprocess.run(["cmd", "/c", "rmdir", str(junc)], check=False, capture_output=True)

    def test_07_audit_hash_chain_and_cli_verify(self) -> None:
        tok = self._pair_device()
        auth_h = {"Authorization": f"Bearer {tok}"}
        self._req("GET", "/api/v1/files", headers=auth_h)

        log_file = self.logs / "audit.jsonl"
        ok, count, msg = verify_audit_file(log_file)
        self.assertTrue(ok, msg)
        self.assertGreaterEqual(count, 2)
        self.assertEqual(cli_main(["--verify-audit", str(log_file)]), 0)

        # Tamper with a copy -> must fail verification
        tampered = self.tmp / "audit_tampered.jsonl"
        lines = log_file.read_text(encoding="utf-8").splitlines()
        rec = json.loads(lines[0])
        rec["reason"] = "FORGED"
        lines[0] = json.dumps(rec, ensure_ascii=False)
        tampered.write_text("\n".join(lines) + "\n", encoding="utf-8")
        ok2, seq2, _ = verify_audit_file(tampered)
        self.assertFalse(ok2)
        self.assertEqual(seq2, 1)
        self.assertEqual(cli_main(["--verify-audit", str(tampered)]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
