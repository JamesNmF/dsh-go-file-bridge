"""Minimal Tkinter desktop control window for DSH-Go Controlled File Bridge."""

from __future__ import annotations

import os
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import qrcode
from PIL import Image, ImageTk

from . import DEFAULT_ALLOWED_EXTENSIONS, DEFAULT_PORT
from .audit import AuditLogger
from .auth import AuthManager
from .config import (
    BridgeConfig,
    ConfigStore,
    default_state_dir,
    ensure_root_zones,
    is_allowed_bind_ip,
    list_private_ipv4_interfaces,
    validate_root_dir,
)
from .errors import BridgeError
from .sandbox import FileSandbox
from .server import BridgeHTTPSServer, BridgeRuntime
from .tls_cert import ensure_self_signed_cert

AUDIT_LIMIT = 10


class BridgeGUI:
    """Desktop control panel: folder sandbox, LAN bind, pairing QR, kill switch, audit tail."""

    def __init__(self, root: tk.Tk, state_dir: Path) -> None:
        self.root = root
        self.state_dir = Path(state_dir)
        self.config_store = ConfigStore(self.state_dir)
        self.cfg = self.config_store.load()
        self.auth = AuthManager(self.state_dir)

        self.runtime: BridgeRuntime | None = None
        self.https_server: BridgeHTTPSServer | None = None
        self.audit: AuditLogger | None = None

        self._qr_photo: ImageTk.PhotoImage | None = None
        self._pairing_uri: str = ""
        self._countdown_job: str | None = None
        self._audit_job: str | None = None
        self._closing = False

        self.root.title("DSH-Go 受控文件桥梁 (零 AI · 仅局域网)")
        self.root.geometry("960x700")
        self.root.minsize(860, 620)

        self.root_dir_var = tk.StringVar(value=self.cfg.root_dir)
        self.ip_var = tk.StringVar(value=self.cfg.host or "127.0.0.1")
        self.port_var = tk.StringVar(value=str(self.cfg.port or DEFAULT_PORT))
        self.allow_pdf_var = tk.BooleanVar(value=".pdf" in self.cfg.allowed_extensions)
        self.allow_txt_var = tk.BooleanVar(value=".txt" in self.cfg.allowed_extensions)
        self.allow_cross_subnet_var = tk.BooleanVar(value=self.cfg.allow_cross_subnet)
        self.persistent_pairing_var = tk.BooleanVar(value=self.cfg.persistent_pairing)
        self.status_var = tk.StringVar(value="未启动 — 请选择受控目录并点击启动服务")

        self._build_ui()
        self._refresh_ips()
        self._refresh_paired_device()
        self._set_buttons(running=False, paused=False)
        self._schedule_poll()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _build_ui(self) -> None:
        outer = ttk.Frame(self.root, padding=10)
        outer.pack(fill="both", expand=True)

        # Config panel
        cfg_frame = ttk.LabelFrame(outer, text="1. 受控目录与局域网监听", padding=8)
        cfg_frame.pack(fill="x", pady=(0, 8))

        ttk.Label(cfg_frame, text="受控根目录:").grid(row=0, column=0, sticky="w", padx=(0, 6), pady=3)
        ttk.Entry(cfg_frame, textvariable=self.root_dir_var).grid(
            row=0, column=1, columnspan=2, sticky="ew", padx=(0, 6), pady=3
        )
        ttk.Button(cfg_frame, text="选择目录...", command=self._browse_root).grid(row=0, column=3, sticky="w", pady=3)

        ttk.Label(cfg_frame, text="局域网 IP:").grid(row=1, column=0, sticky="w", padx=(0, 6), pady=3)
        self.ip_combo = ttk.Combobox(cfg_frame, textvariable=self.ip_var, state="readonly", width=22)
        self.ip_combo.grid(row=1, column=1, sticky="w", padx=(0, 6), pady=3)

        ttk.Label(cfg_frame, text="端口:").grid(row=1, column=2, sticky="e", padx=(8, 6), pady=3)
        ttk.Entry(cfg_frame, textvariable=self.port_var, width=10).grid(row=1, column=3, sticky="w", pady=3)

        opts = ttk.Frame(cfg_frame)
        opts.grid(row=2, column=0, columnspan=4, sticky="w", pady=(4, 4))
        ttk.Checkbutton(opts, text="允许 .pdf", variable=self.allow_pdf_var).pack(side="left", padx=(0, 14))
        ttk.Checkbutton(opts, text="允许 .txt", variable=self.allow_txt_var).pack(side="left", padx=(0, 14))
        ttk.Checkbutton(opts, text="允许跨私有子网访问", variable=self.allow_cross_subnet_var).pack(side="left", padx=(0, 14))
        self.persistent_pairing_check = ttk.Checkbutton(
            opts, text="新配对长期有效（手动吊销）", variable=self.persistent_pairing_var,
        )
        self.persistent_pairing_check.pack(side="left")

        btns = ttk.Frame(cfg_frame)
        btns.grid(row=3, column=0, columnspan=4, sticky="w", pady=(6, 0))
        self.start_btn = ttk.Button(btns, text="启动服务", command=self._start_server)
        self.start_btn.pack(side="left", padx=(0, 8))
        self.stop_btn = ttk.Button(btns, text="停止服务", command=self._stop_server)
        self.stop_btn.pack(side="left", padx=(0, 18))
        self.pause_btn = ttk.Button(btns, text="立即暂停访问 (急停)", command=lambda: self._set_paused(True))
        self.pause_btn.pack(side="left", padx=(0, 8))
        self.resume_btn = ttk.Button(btns, text="恢复访问", command=lambda: self._set_paused(False))
        self.resume_btn.pack(side="left")
        cfg_frame.columnconfigure(1, weight=1)

        # Pairing panel
        pair_frame = ttk.LabelFrame(outer, text="2. 手机扫码配对与设备管理", padding=8)
        pair_frame.pack(fill="x", pady=(0, 8))

        left = ttk.Frame(pair_frame)
        left.pack(side="left", padx=(0, 16))
        self.pair_btn = ttk.Button(left, text="开启手机配对 (60秒)", command=self._open_pairing)
        self.pair_btn.pack(anchor="w", pady=(0, 6))
        self.qr_label = ttk.Label(left, text="启动服务后点击上方按钮生成二维码", width=30, anchor="center")
        self.qr_label.pack(anchor="w", pady=(0, 6))
        self.code_label = ttk.Label(left, text="一次性配对码：—")
        self.code_label.pack(anchor="w")
        self.countdown_label = ttk.Label(left, text="")
        self.countdown_label.pack(anchor="w")
        self.copy_btn = ttk.Button(left, text="复制配对串", command=self._copy_uri, state="disabled")
        self.copy_btn.pack(anchor="w", pady=(6, 0))

        right = ttk.Frame(pair_frame)
        right.pack(side="left", fill="both", expand=True)
        self.paired_label = ttk.Label(right, text="已绑定手机：未绑定")
        self.paired_label.pack(anchor="w", pady=(0, 8))
        self.revoke_btn = ttk.Button(right, text="吊销已绑定手机", command=self._revoke_device)
        self.revoke_btn.pack(anchor="w", pady=(0, 8))
        self.lockout_label = ttk.Label(right, text="", foreground="red")
        self.lockout_label.pack(anchor="w")

        # Quick open dirs
        act_frame = ttk.LabelFrame(outer, text="3. 快捷目录", padding=8)
        act_frame.pack(fill="x", pady=(0, 8))
        ttk.Button(act_frame, text="打开 inbox (只读源)", command=lambda: self._open_zone("inbox")).pack(side="left", padx=(0, 8))
        ttk.Button(act_frame, text="打开 outbox (新结果)", command=lambda: self._open_zone("outbox")).pack(side="left", padx=(0, 8))
        ttk.Button(act_frame, text="打开 logs (审计日志)", command=lambda: self._open_zone("logs")).pack(side="left")

        # Audit tail
        log_frame = ttk.LabelFrame(outer, text="4. 最近审计记录 (最新 10 条)", padding=8)
        log_frame.pack(fill="both", expand=True)
        cols = ("seq", "ts", "event", "status", "rel_path", "reason")
        self.tree = ttk.Treeview(log_frame, columns=cols, show="headings", height=8)
        for cid, title, w in (
            ("seq", "#", 45),
            ("ts", "时间", 165),
            ("event", "事件", 130),
            ("status", "结果", 65),
            ("rel_path", "相对路径", 260),
            ("reason", "说明", 160),
        ):
            self.tree.heading(cid, text=title)
            self.tree.column(cid, width=w, anchor="w")
        sb = ttk.Scrollbar(log_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        ttk.Label(outer, textvariable=self.status_var, anchor="w").pack(fill="x", pady=(6, 0))

    def _set_buttons(self, running: bool, paused: bool) -> None:
        self.start_btn.config(state="disabled" if running else "normal")
        self.stop_btn.config(state="normal" if running else "disabled")
        self.pause_btn.config(state="normal" if running and not paused else "disabled")
        self.resume_btn.config(state="normal" if running and paused else "disabled")
        self.pair_btn.config(state="normal" if running else "disabled")
        self.persistent_pairing_check.config(state="disabled" if running else "normal")

    def _refresh_ips(self) -> None:
        ifaces = list_private_ipv4_interfaces()
        ips = [i.ip for i in ifaces]
        if "127.0.0.1" not in ips:
            ips.append("127.0.0.1")
        self.ip_combo["values"] = tuple(ips)
        if self.ip_var.get() not in ips:
            self.ip_var.set(ips[0])

    def _browse_root(self) -> None:
        chosen = filedialog.askdirectory(title="选择受控共享根目录")
        if not chosen:
            return
        try:
            validated = validate_root_dir(chosen)
        except ValueError as exc:
            messagebox.showerror("目录不符合安全规范", str(exc))
            return
        self.root_dir_var.set(str(validated))

    def _collect_extensions(self) -> list[str]:
        exts = list(DEFAULT_ALLOWED_EXTENSIONS)
        if self.allow_pdf_var.get():
            exts.append(".pdf")
        if self.allow_txt_var.get():
            exts.append(".txt")
        return exts

    def _start_server(self) -> None:
        try:
            root = validate_root_dir(self.root_dir_var.get())
            _inbox, _outbox, logs_dir = ensure_root_zones(root)
        except ValueError as exc:
            messagebox.showerror("目录无效", str(exc))
            return

        ip = self.ip_var.get().strip()
        if not is_allowed_bind_ip(ip):
            messagebox.showerror("IP 无效", "仅允许绑定 RFC 1918 私有局域网 IP 或 127.0.0.1")
            return

        try:
            port = int(self.port_var.get().strip())
            if not (1024 <= port <= 65535):
                raise ValueError
        except ValueError:
            messagebox.showerror("端口无效", "端口必须为 1024–65535 之间的整数")
            return

        cfg = BridgeConfig(
            root_dir=str(root),
            host=ip,
            port=port,
            allowed_extensions=self._collect_extensions(),
            allow_cross_subnet=self.allow_cross_subnet_var.get(),
            persistent_pairing=self.persistent_pairing_var.get(),
        )
        try:
            cert = ensure_self_signed_cert(self.state_dir, bind_ip=ip)
            audit = AuditLogger(logs_dir / "audit.jsonl")
            sandbox = FileSandbox(root, cfg.allowed_extensions, cfg.max_file_bytes)
            runtime = BridgeRuntime(cfg, 24, cert, audit, self.auth, sandbox)
            srv = BridgeHTTPSServer(runtime)
            srv.start_in_thread()
        except Exception as exc:
            messagebox.showerror("启动失败", str(exc))
            return

        self.cfg = cfg
        self.config_store.save(cfg)
        self.audit = audit
        self.runtime = runtime
        self.https_server = srv
        self.auth.set_paused(False)
        audit.log(
            event="SERVICE_START",
            status="ALLOW",
            reason="GUI",
            extra={"host": ip, "port": srv.actual_port, "root_label": runtime.root_label},
        )
        self._set_buttons(running=True, paused=False)
        self.status_var.set(f"运行中：https://{ip}:{srv.actual_port}  指纹：{cert.fingerprint_sha256[:16]}...")
        self._refresh_audit()

    def _stop_server(self) -> None:
        if self.https_server is not None:
            self.https_server.stop()
            self.https_server = None
        if self.audit is not None:
            self.audit.log(event="SERVICE_STOP", status="ALLOW", reason="GUI")
        self.auth.close_pairing_window()
        self.runtime = None
        self._pairing_uri = ""
        self.copy_btn.config(state="disabled")
        self._set_buttons(running=False, paused=False)
        self.status_var.set("服务已停止")
        self._refresh_audit()

    def _set_paused(self, paused: bool) -> None:
        if self.https_server is None:
            return
        self.auth.set_paused(paused)
        if self.audit is not None:
            self.audit.log(
                event="SERVICE_PAUSE" if paused else "SERVICE_RESUME",
                status="ALLOW",
                reason="GUI",
            )
        self._set_buttons(running=True, paused=paused)
        self.status_var.set("已暂停局域网访问 (急停中)" if paused else f"运行中：https://{self.cfg.host}:{self.https_server.actual_port}")
        self._refresh_audit()

    def _open_pairing(self) -> None:
        if self.runtime is None or self.https_server is None:
            return
        try:
            win = self.auth.open_pairing_window()
        except BridgeError as exc:
            messagebox.showwarning("无法开启配对", exc.message)
            self._refresh_status_poll()
            return
        uri = AuthManager.build_pairing_uri(
            self.cfg.host,
            self.https_server.actual_port,
            win.code,
            self.runtime.cert_bundle.fingerprint_sha256,
            win.expires_unix,
        )
        self._pairing_uri = uri
        if self.audit is not None:
            self.audit.log(event="PAIR_WINDOW_OPEN", status="ALLOW", reason="GUI")
        self._render_qr(uri)
        self.code_label.config(text=f"一次性配对码：{win.code}")
        self.copy_btn.config(state="normal")
        self._refresh_status_poll()

    def _render_qr(self, uri: str) -> None:
        qr = qrcode.QRCode(version=None, box_size=5, border=2)
        qr.add_data(uri)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white").get_image()
        img = img.resize((200, 200), Image.Resampling.NEAREST)
        self._qr_photo = ImageTk.PhotoImage(img)
        self.qr_label.config(image=self._qr_photo, text="")

    def _copy_uri(self) -> None:
        if not self._pairing_uri:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(self._pairing_uri)
        self.root.update_idletasks()
        self.status_var.set("已复制 dshbridge:// 配对串到剪贴板")

    def _revoke_device(self) -> None:
        if not self.auth.is_paired():
            messagebox.showinfo("提示", "当前未绑定任何手机设备")
            return
        if not messagebox.askyesno("确认吊销", "确定立即吊销当前已绑定手机的访问令牌？"):
            return
        self.auth.revoke_current()
        if self.audit is not None:
            self.audit.log(event="TOKEN_REVOKE", status="ALLOW", reason="GUI")
        self._refresh_paired_device()
        self._refresh_audit()

    def _open_zone(self, zone: str) -> None:
        root_str = self.root_dir_var.get().strip()
        if not root_str:
            messagebox.showinfo("提示", "请先选择受控根目录")
            return
        target = Path(root_str) / zone
        if not target.is_dir():
            messagebox.showinfo("提示", f"目录尚未创建：{target}")
            return
        if hasattr(os, "startfile"):
            os.startfile(str(target))  # type: ignore[attr-defined]

    def _refresh_paired_device(self) -> None:
        dev = self.auth.get_paired_device()
        if dev is None:
            self.paired_label.config(text="已绑定手机：未绑定")
        else:
            validity = "长期有效（可吊销）" if dev.expires_at is None else f"到期：{dev.expires_at[:19]}"
            self.paired_label.config(text=f"已绑定手机：{dev.device_name}  {validity}")

    def _refresh_audit(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)
        if self.audit is None:
            return
        for rec in self.audit.recent(AUDIT_LIMIT):
            self.tree.insert(
                "",
                "end",
                values=(
                    rec.get("seq", ""),
                    str(rec.get("ts", ""))[:19],
                    rec.get("event", ""),
                    rec.get("status", ""),
                    rec.get("rel_path") or "",
                    rec.get("reason", ""),
                ),
            )

    def _refresh_status_poll(self) -> None:
        st = self.auth.get_pairing_status()
        if st["locked"]:
            self.lockout_label.config(text=f"警告：配对尝试失败过多，已锁定（剩余 {st['retry_after_sec']} 秒）")
        else:
            self.lockout_label.config(text="")
        if st["open"]:
            self.countdown_label.config(text=f"配对窗口剩余 {st['remaining_sec']} 秒")
        else:
            if self._pairing_uri:
                self._pairing_uri = ""
                self.copy_btn.config(state="disabled")
                self.countdown_label.config(text="配对窗口已关闭")
        self._refresh_paired_device()
        if self.https_server is not None:
            paused = self.auth.is_paused(self.cfg.idle_timeout_minutes)
            self._set_buttons(running=True, paused=paused)
        self._refresh_audit()

    def _schedule_poll(self) -> None:
        if self._closing:
            return
        self._refresh_status_poll()
        self._audit_job = self.root.after(1500, self._schedule_poll)

    def _on_close(self) -> None:
        self._closing = True
        if self._audit_job is not None:
            try:
                self.root.after_cancel(self._audit_job)
            except Exception:
                pass
        if self.https_server is not None:
            self.https_server.stop()
            if self.audit is not None:
                self.audit.log(event="SERVICE_STOP", status="ALLOW", reason="WINDOW_CLOSE")
        self.root.destroy()


def run_gui(state_dir: Path | None = None) -> int:
    root = tk.Tk()
    BridgeGUI(root, state_dir if state_dir is not None else default_state_dir())
    root.mainloop()
    return 0
