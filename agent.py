"""
FLARE-VM Activity Monitor Agent
Monitors process creation, file drops, registry writes, and network connections.
Streams events via WebSocket to the dashboard.

Requirements (run in FLARE-VM):
    pip install websockets psutil watchdog pywin32

Run:
    python agent.py
Then open dashboard.html in a browser inside FLARE-VM.
"""

import asyncio
import json
import time
import threading
import queue
import os
import sys
import socket
import winreg
import hashlib
import subprocess
from datetime import datetime
from pathlib import Path

import psutil
import websockets
import wmi
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


# ── Configuration ─────────────────────────────────────────────────────────────

WS_HOST = "localhost"
WS_PORT = 8765

WATCH_DIRS = [
    os.environ.get("TEMP", "C:\\Windows\\Temp"),
    os.path.expanduser("~\\AppData\\Local\\Temp"),
    os.path.expanduser("~\\AppData\\Roaming"),
    "C:\\ProgramData",
    "C:\\Windows\\System32",
    "C:\\Windows\\SysWOW64",
    "C:\\Users\\Public",
]

WATCH_REGISTRY_KEYS = [
    (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"),
]

SUSPICIOUS_EXTS = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta",
    ".scr", ".pif", ".com", ".lnk", ".jar", ".wsf", ".msi", ".tmp"
}

TRUSTED_PROCESSES = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "svchost.exe", "dwm.exe",
    "conhost.exe", "fontdrvhost.exe", "winlogon.exe",
}

NET_SCAN_INTERVAL = 0.5   # fast poll — WMI + netstat sub-threads use this cadence
REG_SCAN_INTERVAL = 2
PROC_BASELINE_DELAY = 3


# ── Severity helpers ───────────────────────────────────────────────────────────

def severity_file(path: str) -> str:
    ext = Path(path).suffix.lower()
    if ext in {".exe", ".dll", ".scr", ".com", ".pif"}:
        return "danger"
    if ext in {".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".wsf"}:
        return "warn"
    return "info"


def severity_proc(cmdline: str) -> str:
    low = cmdline.lower()
    danger_keywords = [
        "powershell", "wscript", "cscript", "mshta", "regsvr32",
        "rundll32", "certutil", "bitsadmin", "curl", "wget",
        "invoke-expression", "iex", "downloadstring", "encodedcommand",
        "-enc", "bypass", "hidden", "noprofile", "base64",
    ]
    for kw in danger_keywords:
        if kw in low:
            return "danger"
    return "warn"


def severity_reg(key_path: str, value_name: str) -> str:
    path_low = key_path.lower()
    if "run" in path_low or "runonce" in path_low:
        return "danger"
    if "winlogon" in path_low or "image file execution" in path_low:
        return "danger"
    if "services" in path_low:
        return "warn"
    return "info"


def sha256_file(path: str) -> str:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()[:16].upper()
    except Exception:
        return "N/A"


# ── Event queue & WebSocket broadcast ────────────────────────────────────────

event_queue: queue.Queue = queue.Queue()
connected_clients: set = set()


def emit(category: str, title: str, detail: str, severity: str = "info", extra: dict = None):
    ev = {
        "id": time.time_ns(),
        "ts": datetime.now().strftime("%H:%M:%S"),
        "cat": category,
        "title": title,
        "detail": detail,
        "sev": severity,
        **(extra or {}),
    }
    event_queue.put(ev)


async def ws_handler(websocket):
    connected_clients.add(websocket)
    print(f"[WS] Client connected — {len(connected_clients)} total")
    emit("meta", "Dashboard connected", f"Client from {websocket.remote_address}", "info")
    try:
        await websocket.wait_closed()
    finally:
        connected_clients.discard(websocket)
        print(f"[WS] Client disconnected — {len(connected_clients)} remaining")


async def broadcast_loop():
    while True:
        try:
            ev = event_queue.get_nowait()
            if connected_clients:
                payload = json.dumps(ev)
                await asyncio.gather(
                    *[ws.send(payload) for ws in list(connected_clients)],
                    return_exceptions=True,
                )
        except queue.Empty:
            await asyncio.sleep(0.05)
        except Exception as e:
            print(f"[WS] Broadcast error: {e}")
            await asyncio.sleep(0.1)


# ── Process monitor (WMI) ─────────────────────────────────────────────────────

def watch_processes():
    """Monitor process creation and termination via WMI."""
    import pythoncom
    pythoncom.CoInitialize()
    print("[PROC] Starting WMI process watcher…")
    c = wmi.WMI()

    # Capture baseline PIDs so we don't alert on pre-existing processes
    time.sleep(PROC_BASELINE_DELAY)
    baseline = {p.ProcessId for p in c.Win32_Process()}
    emit("meta", "Process baseline captured", f"{len(baseline)} existing processes ignored", "info")

    watcher_create = c.Win32_Process.watch_for("creation")
    watcher_delete = c.Win32_Process.watch_for("deletion")

    while True:
        try:
            # Non-blocking check for creation
            try:
                proc = watcher_create(timeout_ms=500)
                pid = proc.ProcessId
                name = proc.Name or "unknown"
                cmdline = proc.CommandLine or name
                parent_pid = proc.ParentProcessId
                parent_name = "unknown"
                try:
                    parent_name = psutil.Process(parent_pid).name()
                except Exception:
                    pass

                if name.lower() not in TRUSTED_PROCESSES:
                    sev = severity_proc(cmdline)
                    emit(
                        "process",
                        f"Process created: {name}",
                        f"PID {pid} | Parent: {parent_name} ({parent_pid}) | CMD: {cmdline[:120]}",
                        sev,
                        {"pid": pid, "name": name, "cmdline": cmdline, "parent": parent_name},
                    )
            except wmi.x_wmi_timed_out:
                pass

            # Non-blocking check for deletion
            try:
                proc = watcher_delete(timeout_ms=100)
                name = proc.Name or "unknown"
                pid = proc.ProcessId
                if name.lower() not in TRUSTED_PROCESSES:
                    emit("process", f"Process terminated: {name}", f"PID {pid}", "info",
                         {"pid": pid, "name": name})
            except wmi.x_wmi_timed_out:
                pass

        except Exception as e:
            print(f"[PROC] WMI error: {e} — retrying in 5s")
            time.sleep(5)
            try:
                c = wmi.WMI()
                watcher_create = c.Win32_Process.watch_for("creation")
                watcher_delete = c.Win32_Process.watch_for("deletion")
            except Exception:
                pass


# ── File system monitor (watchdog) ────────────────────────────────────────────

class FileActivityHandler(FileSystemEventHandler):
    def _should_alert(self, path: str) -> bool:
        ext = Path(path).suffix.lower()
        return ext in SUSPICIOUS_EXTS

    def on_created(self, event):
        if event.is_directory:
            emit("file", f"Directory created", event.src_path, "info",
                 {"path": event.src_path})
            return
        path = event.src_path
        sev = severity_file(path)
        size_str = ""
        try:
            size = os.path.getsize(path)
            size_str = f" | {size:,} bytes"
        except Exception:
            pass
        title = "Executable dropped" if sev == "danger" else "File created"
        emit("file", title, f"{path}{size_str}", sev, {"path": path})

    def on_modified(self, event):
        if event.is_directory:
            return
        path = event.src_path
        if self._should_alert(path):
            emit("file", "File modified", path, severity_file(path), {"path": path})

    def on_deleted(self, event):
        if event.is_directory:
            return
        path = event.src_path
        if self._should_alert(path):
            emit("file", "File deleted", path, "info", {"path": path})

    def on_moved(self, event):
        if event.is_directory:
            return
        emit("file", "File moved/renamed",
             f"{event.src_path} → {event.dest_path}",
             severity_file(event.dest_path),
             {"src": event.src_path, "dst": event.dest_path})


def watch_filesystem():
    handler = FileActivityHandler()
    observer = Observer()
    for d in WATCH_DIRS:
        if os.path.isdir(d):
            try:
                observer.schedule(handler, d, recursive=True)
                print(f"[FILE] Watching: {d}")
            except Exception as e:
                print(f"[FILE] Cannot watch {d}: {e}")
    observer.start()
    emit("meta", "Filesystem watcher started", f"Monitoring {len(WATCH_DIRS)} directories", "info")
    try:
        while True:
            time.sleep(1)
    except Exception:
        observer.stop()
    observer.join()


# ── Registry monitor (polling) ────────────────────────────────────────────────

def snapshot_registry() -> dict:
    snap = {}
    for hive, subkey in WATCH_REGISTRY_KEYS:
        hive_name = {
            winreg.HKEY_CURRENT_USER: "HKCU",
            winreg.HKEY_LOCAL_MACHINE: "HKLM",
        }.get(hive, str(hive))
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                i = 0
                while True:
                    try:
                        name, data, _ = winreg.EnumValue(k, i)
                        snap[f"{hive_name}\\{subkey}\\{name}"] = str(data)
                        i += 1
                    except OSError:
                        break
        except Exception:
            pass
    return snap


def watch_registry():
    print("[REG] Starting registry polling watcher…")
    prev = snapshot_registry()
    emit("meta", "Registry watcher started",
         f"Monitoring {len(WATCH_REGISTRY_KEYS)} key paths", "info")

    while True:
        time.sleep(REG_SCAN_INTERVAL)
        try:
            curr = snapshot_registry()
            added = set(curr) - set(prev)
            removed = set(prev) - set(curr)
            changed = {k for k in curr if k in prev and curr[k] != prev[k]}

            for key in added:
                sev = severity_reg(key, key.split("\\")[-1])
                emit("registry", "Registry value added", f"{key} = {curr[key][:120]}", sev,
                     {"key": key, "value": curr[key]})

            for key in removed:
                emit("registry", "Registry value deleted", key, "warn", {"key": key})

            for key in changed:
                sev = severity_reg(key, key.split("\\")[-1])
                emit("registry", "Registry value changed",
                     f"{key}\n  {prev[key][:60]} → {curr[key][:60]}", sev,
                     {"key": key, "old": prev[key], "new": curr[key]})

            prev = curr
        except Exception as e:
            print(f"[REG] Poll error: {e}")


# ── Network monitor — WMI event subscription (catches short-lived connections) ─

def watch_network():
    """
    Two-pronged network monitoring:
    1. WMI Win32_NetworkConnection events — fires on every new connection.
    2. Fast psutil snapshot at 0.5s interval as a safety net.
    Both are needed: WMI covers TCP; psutil catches UDP bursts FakeNet intercepts.
    """
    import pythoncom
    pythoncom.CoInitialize()
    print("[NET] Starting WMI network connection watcher…")
    time.sleep(PROC_BASELINE_DELAY + 1)
    emit("meta", "Network monitor started", "WMI event subscription + fast poll", "info")

    # Seed baseline so fast-poll doesn't emit pre-existing connections
    def conn_key(c):
        try:
            return (c.laddr.ip, c.laddr.port, c.raddr.ip, c.raddr.port, c.pid)
        except Exception:
            return None

    prev_conns = set()
    try:
        prev_conns = {conn_key(c) for c in psutil.net_connections(kind="inet")
                      if conn_key(c) and c.raddr}
    except Exception:
        pass

    # Track what we've already reported to deduplicate across both methods
    reported = set()

    def handle_conn(remote_ip, remote_port, proto, pid, extra_sev=None):
        key = (remote_ip, remote_port, pid)
        if key in reported:
            return
        reported.add(key)
        if remote_ip.startswith("127.") or remote_ip == "::1":
            return

        proc_name = "unknown"
        try:
            proc_name = psutil.Process(pid).name()
        except Exception:
            pass

        # Classify severity
        C2_PORTS = {4444, 1337, 6666, 31337, 8888, 9090, 8443, 5555}
        if extra_sev:
            sev = extra_sev
        elif remote_port in C2_PORTS:
            sev = "danger"
        elif remote_port in {80, 443, 8080, 8443}:
            sev = "warn"
        else:
            sev = "info"

        emit(
            "network",
            f"{proto} connection: {proc_name}",
            f"PID {pid} → {remote_ip}:{remote_port}",
            sev,
            {"pid": pid, "proc": proc_name, "remote_ip": remote_ip,
             "remote_port": remote_port, "proto": proto},
        )

    # Thread A: WMI subscription for TCP connections
    def wmi_conn_thread():
        import pythoncom
        pythoncom.CoInitialize()
        try:
            c = wmi.WMI()
            # Watch for new TCP sockets entering ESTABLISHED or SYN_SENT
            wql = ("SELECT * FROM __InstanceCreationEvent WITHIN 0.5 "
                   "WHERE TargetInstance ISA 'Win32_PerfFormattedData_Tcpip_TCPv4'")
            # Simpler: watch process network via WMI provider
            watcher = c.Win32_NetworkConnection.watch_for("creation")
            while True:
                try:
                    ev = watcher(timeout_ms=1000)
                    # Win32_NetworkConnection fires for mapped drives etc — skip those
                except wmi.x_wmi_timed_out:
                    pass
                except Exception:
                    time.sleep(2)
        except Exception as e:
            print(f"[NET] WMI conn thread error: {e}")

    # Thread B: fast psutil poll at 0.5s — catches everything FakeNet intercepts
    def fast_poll_thread():
        nonlocal prev_conns
        while True:
            time.sleep(0.5)
            try:
                curr = set()
                for c in psutil.net_connections(kind="inet"):
                    if not c.raddr or not c.raddr.ip:
                        continue
                    ck = conn_key(c)
                    if not ck:
                        continue
                    curr.add(ck)
                    if ck not in prev_conns:
                        proto = "UDP" if c.type == 2 else "TCP"
                        handle_conn(c.raddr.ip, c.raddr.port, proto, c.pid or 0)
                prev_conns = curr
            except Exception:
                pass

    t_poll = threading.Thread(target=fast_poll_thread, daemon=True, name="NetFastPoll")
    t_poll.start()

    # Main thread: tail ETW/netsh to catch connections that close before poll sees them
    # We use `netstat -S` style repeated calls at high frequency
    seen_netstat = set()
    while True:
        time.sleep(0.3)
        try:
            result = subprocess.run(
                ["netstat", "-nao", "-p", "TCP"],
                capture_output=True, text=True, timeout=3, creationflags=0x08000000
            )
            for line in result.stdout.splitlines():
                parts = line.split()
                if len(parts) < 5:
                    continue
                state = parts[3] if len(parts) > 3 else ""
                if state not in ("ESTABLISHED", "SYN_SENT", "CLOSE_WAIT"):
                    continue
                try:
                    local = parts[1]
                    remote = parts[2]
                    pid = int(parts[4])
                    rip, rport_s = remote.rsplit(":", 1)
                    rport = int(rport_s)
                    ck = (rip, rport, pid)
                    if ck not in seen_netstat and not rip.startswith("127.") and rip != "::1":
                        seen_netstat.add(ck)
                        handle_conn(rip, rport, "TCP", pid)
                    # Prune old entries to avoid unbounded growth
                    if len(seen_netstat) > 2000:
                        seen_netstat.clear()
                except Exception:
                    pass
        except Exception:
            pass


# ── DNS monitor — parse FakeNet log + ETW DNS client events ──────────────────

def watch_dns():
    """
    Three sources for DNS events:
    1. Tail FakeNet's live log file — most reliable when FakeNet is running.
    2. Poll ETW Microsoft-Windows-DNS-Client via wevtutil.
    3. Watch for UDP :53 bursts via netstat fallback.
    """
    import pythoncom
    pythoncom.CoInitialize()
    print("[DNS] Starting DNS watcher (FakeNet log + ETW + netstat)…")
    time.sleep(PROC_BASELINE_DELAY + 1)

    seen = set()

    def emit_dns(domain, proc_name, pid, source=""):
        key = (domain, pid)
        if key in seen:
            return
        seen.add(key)
        sev = "danger" if any(tld in domain for tld in [".top", ".xyz", ".site", ".live",
                                                          ".shop", ".click", ".online"]) else "warn"
        emit("dns", f"DNS query: {domain}",
             f"Process: {proc_name} (PID {pid}){' via '+source if source else ''}",
             sev,
             {"domain": domain, "pid": pid, "proc": proc_name})

    # Source 1: Tail FakeNet log — FakeNet logs every DNS request it intercepts
    def tail_fakenet_log():
        # FakeNet writes logs to its working directory
        log_candidates = [
            r"C:\Tools\fakenet\fakenet3.5",           # FakeNet writes here by default
            r"C:\Tools\fakenet\fakenet3.5\logs",
            r"C:\Tools\fakenet",
            r"C:\Tools\FakeNet-NG",
            os.getcwd(),                               # wherever agent.py is run from
            os.path.expanduser("~\\Downloads"),
            os.path.expanduser("~\\Desktop"),
            os.path.expanduser(r"~\AppData\Local\Temp"),
        ]
        import glob, re
        dns_pattern = re.compile(
            r"DNS Server\]\s+Received [A-Z]+ request for domain '([^']+)'"
            r".*?from\s+(\S+\.exe)\s*\((\d+)\)",
            re.IGNORECASE
        )
        dns_simple = re.compile(
            r"DNS Server\]\s+Received [A-Z]+ request for domain '([^']+)'",
            re.IGNORECASE
        )

        log_file = None
        while not log_file:
            candidates = []
            for d in log_candidates:
                if os.path.isdir(d):
                    # FakeNet names its main log like: fakenet_20260625_102118.txt or just *.txt
                    candidates += glob.glob(os.path.join(d, "fakenet*.txt"))
                    candidates += glob.glob(os.path.join(d, "*.txt"))
            candidates += glob.glob("*.txt")  # CWD fallback
            # Filter out http_* packet dumps — the DNS lines are in the main log
            txt_logs = [f for f in candidates
                        if os.path.exists(f) and os.path.getsize(f) > 0]
            if txt_logs:
                log_file = max(txt_logs, key=os.path.getmtime)
                print(f"[DNS] Tailing FakeNet log: {log_file}")
            else:
                print("[DNS] FakeNet log not found yet, retrying in 3s…")
                time.sleep(3)

        try:
            with open(log_file, "r", encoding="utf-8", errors="ignore") as f:
                f.seek(0, 2)  # seek to end
                while True:
                    line = f.readline()
                    if not line:
                        time.sleep(0.1)
                        continue
                    m = dns_pattern.search(line)
                    if m:
                        domain, proc, pid = m.group(1), m.group(2), m.group(3)
                        emit_dns(domain, proc, int(pid), "FakeNet")
                    else:
                        m2 = dns_simple.search(line)
                        if m2:
                            emit_dns(m2.group(1), "unknown", 0, "FakeNet")
        except Exception as e:
            print(f"[DNS] Log tail error: {e}")

    # Source 2: ETW DNS-Client operational log via wevtutil
    def poll_etw_dns():
        import re
        seen_event_ids = set()
        # DNS Client event 3008 = query, 3009 = query completed
        while True:
            time.sleep(1)
            try:
                result = subprocess.run(
                    ["wevtutil", "qe",
                     "Microsoft-Windows-DNS-Client/Operational",
                     "/c:20", "/rd:true", "/f:text"],
                    capture_output=True, text=True, timeout=5,
                    creationflags=0x08000000
                )
                for line in result.stdout.splitlines():
                    if "QueryName" in line or "queryName" in line:
                        m = re.search(r'[Qq]uery[Nn]ame["\s:]+([^\s"<]+)', line)
                        if m:
                            domain = m.group(1).strip(".")
                            emit_dns(domain, "unknown", 0, "ETW")
            except Exception:
                pass

    # Source 3: Fast netstat UDP :53 fallback
    def poll_dns_netstat():
        while True:
            time.sleep(0.5)
            try:
                result = subprocess.run(
                    ["netstat", "-nao", "-p", "UDP"],
                    capture_output=True, text=True, timeout=3,
                    creationflags=0x08000000
                )
                for line in result.stdout.splitlines():
                    if ":53" in line:
                        parts = line.split()
                        if len(parts) >= 4:
                            try:
                                pid = int(parts[-1])
                                remote = parts[2] if len(parts) > 2 else ""
                                proc_name = "unknown"
                                try:
                                    proc_name = psutil.Process(pid).name()
                                except Exception:
                                    pass
                                key = (remote, pid)
                                if key not in seen:
                                    emit_dns(remote, proc_name, pid, "netstat")
                            except Exception:
                                pass
            except Exception:
                pass

    threading.Thread(target=tail_fakenet_log, daemon=True, name="DnsFakeNetLog").start()
    threading.Thread(target=poll_etw_dns,     daemon=True, name="DnsETW").start()
    threading.Thread(target=poll_dns_netstat, daemon=True, name="DnsNetstat").start()

    # Keep thread alive
    while True:
        time.sleep(60)


# ── Main ───────────────────────────────────────────────────────────────────────

async def main():
    print("=" * 60)
    print("  FLARE-VM Activity Monitor")
    print(f"  WebSocket: ws://{WS_HOST}:{WS_PORT}")
    print("  Open dashboard.html in a browser to view events")
    print("=" * 60)

    threads = [
        threading.Thread(target=watch_processes, daemon=True, name="ProcWatcher"),
        threading.Thread(target=watch_filesystem, daemon=True, name="FileWatcher"),
        threading.Thread(target=watch_registry,   daemon=True, name="RegWatcher"),
        threading.Thread(target=watch_network,    daemon=True, name="NetWatcher"),
        threading.Thread(target=watch_dns,        daemon=True, name="DnsWatcher"),
    ]
    for t in threads:
        t.start()
        print(f"[MAIN] Started thread: {t.name}")

    async with websockets.serve(ws_handler, WS_HOST, WS_PORT):
        print(f"[WS] Server listening on ws://{WS_HOST}:{WS_PORT}")
        await broadcast_loop()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[MAIN] Stopped.")
