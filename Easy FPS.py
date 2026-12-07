
import collections
import csv
import ctypes
from ctypes import wintypes
import io
import ipaddress
import platform
import re
import socket
import subprocess
import threading
import time
import tkinter as tk
from tkinter import ttk


FALLBACK_HOST = "8.8.8.8"
PING_INTERVAL_SEC = 1.00
PACKET_WINDOW = 20
HUD_POSITION = "top-left"  
HUD_OPACITY = 0.70
FONT_SIZE = 13
AUTO_DETECT_APP_IP = True

IS_WINDOWS = platform.system().lower() == "windows"

try:
    import dxcam
    HAS_DXCAM = True
except ImportError:
    HAS_DXCAM = False

try:
    import mss
    HAS_MSS = True
except ImportError:
    HAS_MSS = False


if IS_WINDOWS:
    user32 = ctypes.windll.user32
    gdi32 = ctypes.windll.gdi32
    WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)

    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass


def get_process_map() -> dict[int, str]:
    """Return {pid: exe_name} without external packages."""
    proc_map: dict[int, str] = {}
    if not IS_WINDOWS:
        return proc_map
    try:
        out = subprocess.check_output(
            ["tasklist", "/FO", "CSV", "/NH"],
            text=True,
            encoding="utf-8",
            errors="ignore",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            timeout=3,
        )
        for row in csv.reader(io.StringIO(out)):
            if len(row) >= 2 and row[1].isdigit():
                proc_map[int(row[1])] = row[0]
    except Exception:
        pass
    return proc_map


def list_open_windows(exclude_pid: int | None = None) -> list[dict]:
    """Enumerate visible top-level windows with title, PID, and process name."""
    windows: list[dict] = []
    if not IS_WINDOWS:
        return windows

    proc_map = get_process_map()
    seen_hwnds: set[int] = set()

    def _callback(hwnd: int, _lparam: int) -> bool:
        if hwnd in seen_hwnds:
            return True
        if not user32.IsWindowVisible(hwnd) or user32.IsIconic(hwnd):
            return True
        length = user32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return True
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        title = buf.value.strip()
        if not title or title in ("Program Manager", "Settings", "Microsoft Text Input Application"):
            return True

        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if exclude_pid and pid.value == exclude_pid:
            return True

        rect = wintypes.RECT()
        if not user32.GetWindowRect(hwnd, ctypes.byref(rect)):
            return True
        if rect.right - rect.left < 80 or rect.bottom - rect.top < 80:
            return True

        seen_hwnds.add(hwnd)
        windows.append(
            {
                "hwnd": hwnd,
                "pid": pid.value,
                "exe": proc_map.get(pid.value, "unknown.exe"),
                "title": title,
            }
        )
        return True

    user32.EnumWindows(WNDENUMPROC(_callback), 0)
    windows.sort(key=lambda w: (w["exe"].lower(), w["title"].lower()))
    return windows


def get_window_sample_region(hwnd: int, crop_size: int = 160) -> tuple[int, int, int, int] | None:
    """Return a clamped center (left, top, width, height) region inside the target window."""
    if not IS_WINDOWS or not hwnd or not user32.IsWindow(hwnd):
        return None
    if user32.IsIconic(hwnd):
        return None

    rect = wintypes.RECT()
    if not user32.GetWindowRect(hwnd, ctypes.byref(rect)):
        return None

    win_w = rect.right - rect.left
    win_h = rect.bottom - rect.top
    if win_w < 40 or win_h < 40:
        return None

    sw = user32.GetSystemMetrics(0)
    sh = user32.GetSystemMetrics(1)

    w = min(crop_size, max(32, win_w // 2))
    h = min(crop_size, max(32, win_h // 2))
    cx = rect.left + (win_w // 2)
    cy = rect.top + (win_h // 2)

    left = max(0, min(sw - w, cx - w // 2))
    top = max(0, min(sh - h, cy - h // 2))
    return (left, top, w, h)


def is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified)
    except ValueError:
        return False


def split_host_port(addr: str) -> tuple[str, int | None]:
    addr = addr.strip()
    if addr in ("*:*", "0.0.0.0:0", "[::]:0"):
        return "", None
    if addr.startswith("["):
        match = re.match(r"^\[([^\]]+)\]:(\d+)$", addr)
        if match:
            return match.group(1), int(match.group(2))
        return "", None
    if ":" in addr:
        host, port_str = addr.rsplit(":", 1)
        if port_str.isdigit():
            return host, int(port_str)
    return "", None


def detect_process_endpoints(pid: int) -> list[dict]:
    """Find active remote server IPs for a given PID via netstat."""
    endpoints: list[dict] = []
    seen: set[tuple[str, int | None, str]] = set()
    if not pid:
        return endpoints

    cmd = ["netstat", "-ano"] if IS_WINDOWS else ["netstat", "-tunap"]
    try:
        out = subprocess.check_output(
            cmd,
            text=True,
            encoding="utf-8",
            errors="ignore",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            timeout=3,
        )
    except Exception:
        return endpoints

    pid_str = str(pid)
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        proto = parts[0].upper()
        if proto not in ("TCP", "UDP"):
            continue

        if IS_WINDOWS:
            if parts[-1] != pid_str:
                continue
            remote_raw = parts[2]
            state = parts[3].upper() if proto == "TCP" and len(parts) >= 5 else "ACTIVE"
        else:
            if f"{pid_str}/" not in parts[-1]:
                continue
            remote_raw = parts[4] if len(parts) >= 5 else ""
            state = parts[5].upper() if proto == "TCP" and len(parts) >= 6 else "ACTIVE"

        if proto == "TCP" and state not in ("ESTABLISHED", "SYN_SENT"):
            continue

        ip_str, port = split_host_port(remote_raw)
        if not ip_str or ip_str in ("0.0.0.0", "127.0.0.1", "::", "::1"):
            continue
        key = (ip_str, port, proto)
        if key not in seen:
            seen.add(key)
            endpoints.append(
                {
                    "ip": ip_str,
                    "port": port,
                    "proto": proto,
                    "public": is_public_ip(ip_str),
                }
            )

    endpoints.sort(key=lambda e: (not e["public"], e["proto"] != "TCP", e["ip"]))
    return endpoints


def measure_rtt(host: str, tcp_port: int | None = None, proto: str = "ICMP", timeout_ms: int = 1000) -> float | None:
    """Measure RTT in ms via ICMP ping, with optional TCP connect fallback when ICMP is blocked."""
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), host]
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    else:
        timeout_sec = max(1, round(timeout_ms / 1000))
        flag = "-W" if system == "linux" else "-t"
        cmd = ["ping", "-c", "1", flag, str(timeout_sec), host]
        creationflags = 0

    try:
        output = subprocess.check_output(
            cmd,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="ignore",
            creationflags=creationflags,
            timeout=(timeout_ms / 1000) + 1.5,
        )
        match = re.search(r"time[=<]\s*([\d.]+)\s*ms", output, re.IGNORECASE)
        if match:
            return float(match.group(1))
        if "time<1ms" in output.lower():
            return 1.0
    except Exception:
        pass

    # Fallback: if target is an active TCP port and ICMP is blocked by the server
    if proto == "TCP" and tcp_port:
        try:
            t0 = time.perf_counter()
            with socket.create_connection((host, tcp_port), timeout=timeout_ms / 1000.0):
                return (time.perf_counter() - t0) * 1000.0
        except Exception:
            return None

    return None


class AppTelemetryEngine:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.running = True

        self.target_hwnd: int | None = None
        self.target_pid: int | None = None
        self.target_name: str = "Desktop"

        self.ping_host: str = FALLBACK_HOST
        self.ping_port: int | None = None
        self.ping_proto: str = "ICMP"
        self.auto_ip_enabled: bool = AUTO_DETECT_APP_IP

        self.history: collections.deque[float | None] = collections.deque(maxlen=PACKET_WINDOW)
        self.current_ping: float | None = None
        self.jitter_ms: float = 0.0
        self.packet_loss: float = 0.0
        self.fps_value: float = 0.0
        self.fps_source: str = "GDI" if IS_WINDOWS else "IDLE"

        threading.Thread(target=self._network_worker, daemon=True).start()
        threading.Thread(target=self._fps_worker, daemon=True).start()

    def set_target_window(self, hwnd: int | None, pid: int | None, name: str) -> None:
        with self.lock:
            self.target_hwnd = hwnd
            self.target_pid = pid
            self.target_name = name
            self.fps_value = 0.0

    def set_ping_target(self, host: str, port: int | None = None, proto: str = "ICMP") -> None:
        with self.lock:
            if host != self.ping_host or port != self.ping_port:
                self.history.clear()
                self.current_ping = None
                self.jitter_ms = 0.0
                self.packet_loss = 0.0
            self.ping_host = host
            self.ping_port = port
            self.ping_proto = proto

    def _network_worker(self) -> None:
        last_scan = 0.0
        while self.running:
            with self.lock:
                pid = self.target_pid
                auto_ip = self.auto_ip_enabled

            now = time.monotonic()
            if auto_ip and pid and (now - last_scan >= 5.0):
                last_scan = now
                endpoints = detect_process_endpoints(pid)
                if endpoints:
                    best = endpoints[0]
                    self.set_ping_target(best["ip"], best["port"], best["proto"])

            with self.lock:
                host = self.ping_host
                port = self.ping_port
                proto = self.ping_proto

            rtt = measure_rtt(host, port, proto, timeout_ms=1000)
            with self.lock:
                self.history.append(rtt)
                self.current_ping = rtt
                total = len(self.history)
                lost = sum(1 for x in self.history if x is None)
                self.packet_loss = (lost / total) * 100.0 if total else 0.0

                valid = [x for x in self.history if x is not None]
                if len(valid) >= 2:
                    diffs = [abs(valid[i] - valid[i - 1]) for i in range(1, len(valid))]
                    self.jitter_ms = sum(diffs) / len(diffs)
                else:
                    self.jitter_ms = 0.0

            time.sleep(PING_INTERVAL_SEC)

    def _fps_worker(self) -> None:
        if HAS_DXCAM and IS_WINDOWS:
            self._fps_dxcam()
        elif HAS_MSS:
            self._fps_mss()
        elif IS_WINDOWS:
            self._fps_gdi()

    def _fps_dxcam(self) -> None:
        cam = dxcam.create()
        with self.lock:
            self.fps_source = "DXGI"
        prev_sample = None
        frames = 0
        t0 = time.perf_counter()
        while self.running:
            with self.lock:
                hwnd = self.target_hwnd
            region = get_window_sample_region(hwnd, 128) if hwnd else None
            if region:
                l, t, w, h = region
                frame = cam.grab(region=(l, t, l + w, t + h))
            else:
                frame = cam.grab()
            if frame is not None:
                sample = frame.tobytes()[::64]
                if sample != prev_sample:
                    frames += 1
                    prev_sample = sample
            now = time.perf_counter()
            if now - t0 >= 0.5:
                with self.lock:
                    self.fps_value = frames / (now - t0)
                frames = 0
                t0 = now
            time.sleep(0.002)

    def _fps_mss(self) -> None:
        with self.lock:
            self.fps_source = "MSS"
        with mss.mss() as sct:
            prev_sample = None
            frames = 0
            t0 = time.perf_counter()
            while self.running:
                with self.lock:
                    hwnd = self.target_hwnd
                region = get_window_sample_region(hwnd, 128) if hwnd else None
                if region:
                    l, t, w, h = region
                    area = {"left": l, "top": t, "width": w, "height": h}
                else:
                    area = {"left": 100, "top": 100, "width": 128, "height": 128}
                shot = sct.grab(area)
                sample = shot.raw[::32]
                if sample != prev_sample:
                    frames += 1
                    prev_sample = sample
                now = time.perf_counter()
                if now - t0 >= 0.5:
                    with self.lock:
                        self.fps_value = frames / (now - t0)
                    frames = 0
                    t0 = now
                time.sleep(0.003)

    def _fps_gdi(self) -> None:
        """Pure stdlib Win32 GDI BitBlt region-change FPS fallback."""
        with self.lock:
            self.fps_source = "GDI"
        w, h = 64, 64
        hdc_screen = user32.GetDC(0)
        hdc_mem = gdi32.CreateCompatibleDC(hdc_screen)
        hbmp = gdi32.CreateCompatibleBitmap(hdc_screen, w, h)
        old_obj = gdi32.SelectObject(hdc_mem, hbmp)
        buf = (ctypes.c_ubyte * (w * h * 4))()
        SRCCOPY = 0x00CC0020

        prev_sample = None
        frames = 0
        t0 = time.perf_counter()
        try:
            while self.running:
                with self.lock:
                    hwnd = self.target_hwnd
                region = get_window_sample_region(hwnd, w) if hwnd else None
                left, top = (region[0], region[1]) if region else (100, 100)
                gdi32.BitBlt(hdc_mem, 0, 0, w, h, hdc_screen, left, top, SRCCOPY)
                gdi32.GetBitmapBits(hbmp, len(buf), buf)
                sample = bytes(buf)[::16]
                if sample != prev_sample:
                    frames += 1
                    prev_sample = sample
                now = time.perf_counter()
                if now - t0 >= 0.5:
                    with self.lock:
                        self.fps_value = frames / (now - t0)
                    frames = 0
                    t0 = now
                time.sleep(0.008)
        finally:
            gdi32.SelectObject(hdc_mem, old_obj)
            gdi32.DeleteObject(hbmp)
            gdi32.DeleteDC(hdc_mem)
            user32.ReleaseDC(0, hdc_screen)

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "app": self.target_name,
                "fps": self.fps_value,
                "fps_source": self.fps_source,
                "ping": self.current_ping,
                "loss": self.packet_loss,
                "jitter": self.jitter_ms,
                "host": self.ping_host,
                "port": self.ping_port,
            }

    def stop(self) -> None:
        self.running = False


class FloatingOverlay:
    def __init__(self, engine: AppTelemetryEngine) -> None:
        self.engine = engine
        self.switch_requested = False
        self.running = True

        self.root = tk.Tk()
        self.root.title("FPS & Network HUD")
        self.root.overrideredirect(True)
        self.root.attributes("-topmost", True)
        self.root.attributes("-alpha", HUD_OPACITY)
        self.root.configure(bg="#0B0F17")

        self._dx = 0
        self._dy = 0

        frame = tk.Frame(self.root, bg="#0B0F17", padx=12, pady=8, highlightbackground="#1E293B", highlightthickness=1)
        frame.pack()

        font_m = ("Consolas", FONT_SIZE, "bold")
        font_s = ("Consolas", max(9, FONT_SIZE - 3))

        top_row = tk.Frame(frame, bg="#0B0F17")
        top_row.pack(fill="x", pady=(0, 2))

        self.lbl_app = tk.Label(top_row, text="APP : --", fg="#E2E8F0", bg="#0B0F17", font=font_s, anchor="w")
        self.lbl_app.pack(side="left", fill="x", expand=True)

        btn_close = tk.Label(
            top_row,
            text="×",
            fg="#94A3B8",
            bg="#0B0F17",
            font=("Consolas", max(10, FONT_SIZE - 1), "bold"),
            cursor="hand2",
            padx=4,
        )
        btn_close.pack(side="right")
        btn_close.bind("<Button-1>", lambda _e: self.close())

        self.lbl_fps = tk.Label(frame, text="FPS : --", fg="#22C55E", bg="#0B0F17", font=font_m, anchor="w")
        self.lbl_ping = tk.Label(frame, text="PING: -- ms", fg="#38BDF8", bg="#0B0F17", font=font_m, anchor="w")
        self.lbl_loss = tk.Label(frame, text="LOSS: 0.0%", fg="#22C55E", bg="#0B0F17", font=font_m, anchor="w")
        self.lbl_meta = tk.Label(frame, text=f"{FALLBACK_HOST} | Jitter: --", fg="#94A3B8", bg="#0B0F17", font=font_s, anchor="w")

        self.menu = tk.Menu(self.root, tearoff=0, bg="#111827", fg="#E2E8F0", activebackground="#10B981", activeforeground="#042F2E")
        self.menu.add_command(label="Switch App", command=self.switch_app)
        self.menu.add_command(label="Exit", command=self.close)

        for w in (top_row, self.lbl_app, self.lbl_fps, self.lbl_ping, self.lbl_loss, self.lbl_meta):
            if w is not top_row:
                w.pack(fill="x", pady=1)
            w.bind("<Button-1>", self._start_drag)
            w.bind("<B1-Motion>", self._on_drag)
            w.bind("<Button-3>", self._show_menu)

        frame.bind("<Button-1>", self._start_drag)
        frame.bind("<B1-Motion>", self._on_drag)
        frame.bind("<Button-3>", self._show_menu)
        self.root.bind("<Escape>", lambda _e: self.close())
        self.root.protocol("WM_DELETE_WINDOW", self.close)

        self.place_in_corner()
        self._tick()

    def place_in_corner(self) -> None:
        self.root.update_idletasks()
        w = self.root.winfo_reqwidth()
        h = self.root.winfo_reqheight()
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        m = 18
        coords = {
            "top-left": (m, m),
            "top-right": (sw - w - m, m),
            "bottom-left": (m, sh - h - m - 40),
            "bottom-right": (sw - w - m, sh - h - m - 40),
        }
        x, y = coords.get(HUD_POSITION, (sw - w - m, m))
        self.root.geometry(f"+{x}+{y}")

    def _start_drag(self, event: tk.Event) -> None:
        self._dx = event.x
        self._dy = event.y

    def _on_drag(self, event: tk.Event) -> None:
        self.root.geometry(f"+{self.root.winfo_x() + event.x - self._dx}+{self.root.winfo_y() + event.y - self._dy}")

    def _show_menu(self, event: tk.Event) -> None:
        self.menu.tk_popup(event.x_root, event.y_root)

    def _tick(self) -> None:
        if not self.running:
            return
        snap = self.engine.snapshot()
        app_label = snap["app"][:22] + ("..." if len(snap["app"]) > 22 else "")
        self.lbl_app.config(text=f"APP : {app_label}")

        fps = snap["fps"]
        fps_color = "#22C55E" if fps >= 50 else ("#F59E0B" if fps >= 30 else "#EF4444")
        self.lbl_fps.config(text=f"FPS ({snap['fps_source']}): {fps:5.1f}", fg=fps_color)

        ping = snap["ping"]
        if ping is None:
            self.lbl_ping.config(text="PING: TIMEOUT", fg="#EF4444")
        else:
            ping_color = "#22C55E" if ping < 60 else ("#F59E0B" if ping < 120 else "#EF4444")
            self.lbl_ping.config(text=f"PING: {ping:5.1f} ms", fg=ping_color)

        loss = snap["loss"]
        loss_color = "#22C55E" if loss == 0 else ("#F59E0B" if loss < 5 else "#EF4444")
        self.lbl_loss.config(text=f"LOSS: {loss:4.1f}%", fg=loss_color)

        target = f"{snap['host']}:{snap['port']}" if snap["port"] else snap["host"]
        self.lbl_meta.config(text=f"{target} | Jitter: {snap['jitter']:.1f} ms")
        self.root.after(250, self._tick)

    def switch_app(self) -> None:
        self.running = False
        self.switch_requested = True
        self.root.destroy()

    def close(self) -> None:
        self.running = False
        self.switch_requested = False
        self.root.destroy()

    def run(self) -> bool:
        self.root.mainloop()
        return self.switch_requested


class SelectorApp:
    def __init__(self, engine: AppTelemetryEngine) -> None:
        self.engine = engine
        self.launch_requested = False
        self.running = True

        self.root = tk.Tk()
        self.root.title("Easy FPS . Beter Show FPS")
        self.root.geometry("620x520")
        self.root.configure(bg="#0B0F17")

        import os
        self.own_pid = os.getpid()
        self.windows: list[dict] = []
        self.endpoints: list[dict] = []

        self._build_ui()
        self.refresh_windows()
        self._tick()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    def _build_ui(self) -> None:
        pad = {"padx": 14, "pady": 8}
        header = tk.Frame(self.root, bg="#0B0F17")
        header.pack(fill="x", **pad)

        tk.Label(
            header,
            text="Select Game or Application Window",
            fg="#F8FAFC",
            bg="#0B0F17",
            font=("Segoe UI", 12, "bold"),
        ).pack(side="left")

        tk.Button(
            header,
            text="Refresh List",
            command=self.refresh_windows,
            bg="#1E293B",
            fg="#F1F5F9",
            relief="flat",
            padx=10,
            pady=4,
        ).pack(side="right")

        list_frame = tk.Frame(self.root, bg="#111827", highlightbackground="#1E293B", highlightthickness=1)
        list_frame.pack(fill="both", expand=True, padx=14, pady=4)

        self.listbox = tk.Listbox(
            list_frame,
            bg="#111827",
            fg="#E2E8F0",
            selectbackground="#10B981",
            selectforeground="#042F2E",
            font=("Consolas", 10),
            borderwidth=0,
            highlightthickness=0,
        )
        self.listbox.pack(side="left", fill="both", expand=True, padx=6, pady=6)
        self.listbox.bind("<<ListboxSelect>>", self.on_select_window)
        self.listbox.bind("<Double-Button-1>", lambda _e: self.launch_overlay())

        scroll = ttk.Scrollbar(list_frame, orient="vertical", command=self.listbox.yview)
        scroll.pack(side="right", fill="y")
        self.listbox.config(yscrollcommand=scroll.set)

        net_frame = tk.Frame(self.root, bg="#111827", highlightbackground="#1E293B", highlightthickness=1)
        net_frame.pack(fill="x", padx=14, pady=8)

        tk.Label(net_frame, text="Detected Server / Ping Host:", fg="#94A3B8", bg="#111827", font=("Segoe UI", 9)).grid(row=0, column=0, sticky="w", padx=10, pady=6)
        self.host_var = tk.StringVar(value=FALLBACK_HOST)
        self.host_combo = ttk.Combobox(net_frame, textvariable=self.host_var, width=30)
        self.host_combo.grid(row=0, column=1, padx=6, pady=6, sticky="ew")
        self.host_combo.bind("<<ComboboxSelected>>", self.on_host_change)

        tk.Button(
            net_frame,
            text="Apply Host",
            command=self.on_host_change,
            bg="#1E293B",
            fg="#F1F5F9",
            relief="flat",
            padx=10,
        ).grid(row=0, column=2, padx=10, pady=6)
        net_frame.columnconfigure(1, weight=1)

        stats_frame = tk.Frame(self.root, bg="#111827", highlightbackground="#1E293B", highlightthickness=1)
        stats_frame.pack(fill="x", padx=14, pady=4)
        self.lbl_live = tk.Label(
            stats_frame,
            text="FPS: --  |  PING: -- ms  |  LOSS: 0.0%  |  Target: --",
            fg="#22C55E",
            bg="#111827",
            font=("Consolas", 11, "bold"),
            pady=10,
        )
        self.lbl_live.pack(fill="x")

        btn_frame = tk.Frame(self.root, bg="#0B0F17")
        btn_frame.pack(fill="x", padx=14, pady=12)

        tk.Button(
            btn_frame,
            text="Show Floating Overlay HUD",
            command=self.launch_overlay,
            bg="#10B981",
            fg="#052E16",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=16,
            pady=7,
        ).pack(side="left")

        tk.Label(
            btn_frame,
            text="Closes this window and shows only the HUD",
            fg="#64748B",
            bg="#0B0F17",
            font=("Segoe UI", 9),
        ).pack(side="left", padx=12)

    def refresh_windows(self) -> None:
        self.windows = list_open_windows(exclude_pid=self.own_pid)
        self.listbox.delete(0, tk.END)
        for w in self.windows:
            self.listbox.insert(tk.END, f"[{w['exe']}]  {w['title']}  (PID: {w['pid']})")

    def on_select_window(self, _event: tk.Event) -> None:
        sel = self.listbox.curselection()
        if not sel:
            return
        win = self.windows[sel[0]]
        self.engine.set_target_window(win["hwnd"], win["pid"], win["exe"])

        self.endpoints = detect_process_endpoints(win["pid"])
        options = [f"{e['ip']}:{e['port']} ({e['proto']})" if e["port"] else e["ip"] for e in self.endpoints]
        if FALLBACK_HOST not in options:
            options.append(FALLBACK_HOST)
        self.host_combo["values"] = options

        if self.endpoints:
            best = self.endpoints[0]
            label = f"{best['ip']}:{best['port']} ({best['proto']})" if best["port"] else best["ip"]
            self.host_var.set(label)
            self.engine.set_ping_target(best["ip"], best["port"], best["proto"])
        else:
            self.host_var.set(FALLBACK_HOST)
            self.engine.set_ping_target(FALLBACK_HOST, None, "ICMP")

    def on_host_change(self, _event=None) -> None:
        val = self.host_var.get().strip()
        if not val:
            return
        match = re.match(r"^([^:]+):(\d+)\s*\((TCP|UDP)\)$", val)
        if match:
            self.engine.set_ping_target(match.group(1), int(match.group(2)), match.group(3))
        else:
            self.engine.set_ping_target(val.split(":")[0], None, "ICMP")

    def launch_overlay(self) -> None:
        self.running = False
        self.launch_requested = True
        self.root.destroy()

    def _tick(self) -> None:
        if not self.running:
            return
        snap = self.engine.snapshot()
        ping_txt = f"{snap['ping']:.1f} ms" if snap["ping"] is not None else "TIMEOUT"
        self.lbl_live.config(
            text=f"{snap['app']}  |  FPS ({snap['fps_source']}): {snap['fps']:.1f}  |  PING: {ping_txt}  |  LOSS: {snap['loss']:.1f}%"
        )
        self.root.after(250, self._tick)

    def on_close(self) -> None:
        self.running = False
        self.launch_requested = False
        self.root.destroy()

    def run(self) -> bool:
        self.root.mainloop()
        return self.launch_requested


def main() -> None:
    engine = AppTelemetryEngine()
    try:
        while True:
            selector = SelectorApp(engine)
            if not selector.run():
                break
            overlay = FloatingOverlay(engine)
            if not overlay.run():
                break
    finally:
        engine.stop()


if __name__ == "__main__":
    main()
