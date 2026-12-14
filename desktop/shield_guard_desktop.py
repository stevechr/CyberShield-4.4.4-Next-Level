#!/usr/bin/env python3
"""Cybersoft Shield Webroot Guard — graphical local integrity monitor.

All analysis is local. The application never executes scanned files or changes
anything inside the selected webroot. Reports, baselines and event logs are
stored separately from the monitored directory.
"""
from __future__ import annotations

import json
import sys
import threading
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from agent.cybersoft_shield_agent import (
    AGENT_VERSION, compare_baseline, create_baseline, scan_root, write_json,
)

try:
    import updater as update_support
except ImportError:  # source bundle without the updater module
    update_support = None


def apply_app_icon(root: tk.Tk) -> None:
    """Apply the CyberSoft Shield icon at a size the window manager can render."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    if sys.platform == "win32":
        try:
            root.iconbitmap(default=str(base / "assets" / "cybersoft-shield.ico"))
            return
        except Exception:
            pass
    try:
        icon = tk.PhotoImage(file=str(base / "assets" / "cyber-soft-shield-logo.png"))
        factor = max(1, (icon.width() + 63) // 64, (icon.height() + 63) // 64)
        if factor > 1:
            icon = icon.subsample(factor, factor)
        root.iconphoto(True, icon)
        root._cybersoft_icon = icon
    except Exception:
        pass

APP_VERSION = "1.2.0"
APP_HOME = Path.home() / ".cybersoft-shield"


class ShieldGuardApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(f"Cybersoft Shield Webroot Guard · {APP_VERSION}")
        self.root.geometry("940x700")
        self.root.minsize(760, 560)
        self.root.configure(bg="#0b1220")
        self.monitor_stop = threading.Event()
        self.monitor_thread: threading.Thread | None = None
        self.root_path = tk.StringVar()
        self.baseline_path = tk.StringVar(value=str(APP_HOME / "baselines" / "webroot.json"))
        self.interval = tk.IntVar(value=300)
        self.status = tk.StringVar(value="Ready · Local-only analysis")
        self._build()
        self.root.after(3500, lambda: self.check_updates(silent=True))

    def _build(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TButton", padding=8)
        style.configure("TLabel", background="#111c2e", foreground="#e7eefb")
        style.configure("TEntry", fieldbackground="#17243a", foreground="#e7eefb")
        self._build_menu()
        # App title bar
        titlebar = tk.Frame(self.root, bg="#0a1422", padx=14, pady=8)
        titlebar.pack(fill="x")
        tk.Label(titlebar, text="Cybersoft Shield  |  Webroot Guard", bg="#0a1422", fg="#e7eefb", font=("Segoe UI", 10, "bold")).pack(side="left")
        tk.Label(titlebar, text=f"v{APP_VERSION}  ·  offline", bg="#0a1422", fg="#69d6b0", font=("Segoe UI", 9)).pack(side="right")
        self.update_btn = self._button(titlebar, "Check for updates", self.check_updates, "#235eaa")
        self.update_btn.pack(side="right", padx=(0, 10))
        header = tk.Frame(self.root, bg="#101c30", padx=22, pady=18)
        header.pack(fill="x")
        tk.Label(header, text="CYBERSOFT SHIELD", bg="#101c30", fg="#f5f8ff", font=("Segoe UI", 18, "bold")).pack(anchor="w")
        tk.Label(header, text=f"WEBROOT GUARD  ·  v{APP_VERSION}  ·  ENGINE {AGENT_VERSION}  ·  OFFLINE", bg="#101c30", fg="#69d6b0", font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=(4, 0))

        body = tk.Frame(self.root, bg="#0b1220", padx=22, pady=18)
        body.pack(fill="both", expand=True)
        self._path_row(body, "Website / application directory", self.root_path, self._choose_root)
        self._path_row(body, "Trusted baseline (stored outside webroot)", self.baseline_path, self._choose_baseline)

        controls = tk.Frame(body, bg="#0b1220")
        controls.pack(fill="x", pady=(12, 10))
        self._button(controls, "Run security scan", self.run_scan, "#147d70").pack(side="left", padx=(0, 8))
        self._button(controls, "Create trusted baseline", self.make_baseline, "#235eaa").pack(side="left", padx=8)
        self._button(controls, "Compare with baseline", self.compare, "#34445e").pack(side="left", padx=8)

        monitor = tk.Frame(body, bg="#111c2e", padx=12, pady=12)
        monitor.pack(fill="x", pady=(2, 12))
        tk.Label(monitor, text="CONTINUOUS INTEGRITY MONITOR", bg="#111c2e", fg="#e7eefb", font=("Segoe UI", 10, "bold")).pack(side="left")
        tk.Label(monitor, text="Interval (seconds)", bg="#111c2e", fg="#aab9ce").pack(side="left", padx=(18, 6))
        ttk.Spinbox(monitor, from_=30, to=86400, increment=30, width=8, textvariable=self.interval).pack(side="left")
        self.start_btn = self._button(monitor, "Start", self.start_monitor, "#147d70")
        self.start_btn.pack(side="right", padx=(6, 0))
        self.stop_btn = self._button(monitor, "Stop", self.stop_monitor, "#7e3945")
        self.stop_btn.pack(side="right")

        tk.Label(body, text="SECURITY FINDINGS & MONITOR EVENTS", bg="#0b1220", fg="#aab9ce", font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=(4, 6))
        panel = tk.Frame(body, bg="#111c2e", padx=2, pady=2)
        panel.pack(fill="both", expand=True)
        self.output = tk.Text(panel, bg="#0d1727", fg="#dce8f7", insertbackground="#dce8f7", relief="flat", wrap="word", font=("Consolas", 9), padx=12, pady=12)
        self.output.pack(side="left", fill="both", expand=True)
        scroll = ttk.Scrollbar(panel, command=self.output.yview)
        scroll.pack(side="right", fill="y")
        self.output.configure(yscrollcommand=scroll.set)
        footer = tk.Frame(body, bg="#0b1220")
        footer.pack(fill="x", pady=(10, 0))
        tk.Label(footer, textvariable=self.status, bg="#0b1220", fg="#69d6b0", font=("Segoe UI", 9)).pack(side="left")
        tk.Label(footer, text="No file changes · No outbound connections · Human review required", bg="#0b1220", fg="#8394ab", font=("Segoe UI", 8)).pack(side="right")
        self._log("Webroot Guard ready. Select a directory to begin.")
        self.root.protocol("WM_DELETE_WINDOW", self._close)

    def _build_menu(self):
        menubar = tk.Menu(self.root)
        filem = tk.Menu(menubar, tearoff=0)
        filem.add_command(label="Choose webroot...", command=self._choose_root)
        filem.add_command(label="Choose baseline...", command=self._choose_baseline)
        filem.add_separator()
        filem.add_command(label="Save log...", command=self._save_log)
        filem.add_separator()
        filem.add_command(label="Exit", command=self._close)
        menubar.add_cascade(label="File", menu=filem)
        viewm = tk.Menu(menubar, tearoff=0)
        viewm.add_command(label="Clear log", command=self._clear_log)
        viewm.add_command(label="Copy log", command=self._copy_log)
        menubar.add_cascade(label="View", menu=viewm)
        scanm = tk.Menu(menubar, tearoff=0)
        scanm.add_command(label="Run security scan", command=self.run_scan)
        scanm.add_command(label="Create trusted baseline", command=self.make_baseline)
        scanm.add_command(label="Compare with baseline", command=self.compare)
        menubar.add_cascade(label="Scan", menu=scanm)
        helpm = tk.Menu(menubar, tearoff=0)
        helpm.add_command(label="Check for updates", command=self.check_updates)
        helpm.add_command(label="About", command=self._about)
        menubar.add_cascade(label="Help", menu=helpm)
        self.root.config(menu=menubar)

    def _save_log(self):
        path = filedialog.asksaveasfilename(title="Save log", defaultextension=".txt", filetypes=[("Text","*.txt")])
        if path:
            Path(path).write_text(self.output.get("1.0","end"), encoding="utf-8")
            self._log(f"Log saved: {path}")

    def _clear_log(self):
        self.output.delete("1.0","end")
        self._log("Log cleared.")

    def _copy_log(self):
        txt = self.output.get("1.0","end")
        self.root.clipboard_clear(); self.root.clipboard_append(txt)
        self.status.set("Log copied to clipboard")

    def _about(self):
        messagebox.showinfo("About", f"Cybersoft Shield Webroot Guard v{APP_VERSION}\n\nLocal-only webroot integrity and suspicious-file scan.\nNo files are changed. No data leaves this computer.")

    def _set_update_busy(self, busy: bool, text: str = "Check for updates") -> None:
        def apply():
            try:
                self.update_btn.configure(state="disabled" if busy else "normal", text=text)
            except tk.TclError:
                pass
        self.root.after(0, apply)

    def check_updates(self, silent: bool = False):
        if update_support is None:
            if not silent:
                messagebox.showinfo("Updates", "Updates are not available in this source build.\n\nDownload the latest app from cybersoftshield.com/download.html.")
            return
        if silent:
            last_check = int(update_support.load_state("guard").get("last_check") or 0)
            if time.time() - last_check < 86400:
                return
        self._set_update_busy(True, "Checking...")

        def worker():
            try:
                info = update_support.fetch_version_info(update_support.DEFAULT_UPDATE_BASE)
                latest = update_support.app_version(info, "guard")
                has_update = update_support.is_newer(latest, APP_VERSION)
                update_support.save_state("guard", last_check=int(time.time()))

                def on_result():
                    self._set_update_busy(False)
                    if not has_update:
                        if not silent:
                            messagebox.showinfo("Up to Date", f"You are running the latest build (v{APP_VERSION}).")
                        return
                    if silent and update_support.load_state("guard").get("skipped_version") == latest:
                        return
                    if not messagebox.askyesno("Update Available", f"New version v{latest} is available (you have v{APP_VERSION}).\n\nDownload and install now?"):
                        update_support.save_state("guard", skipped_version=latest)
                        return
                    self._set_update_busy(True, "Updating...")

                    def download_worker():
                        try:
                            selection = update_support.asset_for(info, "guard")
                            if not selection:
                                raise RuntimeError("No update is available for this platform. Download the latest app from cybersoftshield.com/download.html.")
                            path, expected, filename = selection

                            def progress(done, total):
                                text = f"Downloading {int(done * 100 / total)}%" if total else "Downloading..."
                                self.root.after(0, lambda t=text: (self.update_btn.configure(text=t), self.status.set(t)))

                            downloaded = update_support.download(update_support.DEFAULT_UPDATE_BASE, path, expected, progress)
                            message = update_support.install(downloaded, info, "guard", filename)
                            self.root.after(0, lambda: (messagebox.showinfo("Update Ready", f"v{latest}: {message}"), self._close()))
                        except Exception as exc:
                            err = str(exc)
                            self.root.after(0, lambda: (self._set_update_busy(False), messagebox.showerror("Update Failed", err)))

                    threading.Thread(target=download_worker, daemon=True).start()

                self.root.after(0, on_result)
            except Exception as exc:
                err = str(exc)

                def on_error():
                    self._set_update_busy(False)
                    if not silent:
                        messagebox.showwarning("Update Check Failed", f"Could not reach the update server.\n\n{err}")

                self.root.after(0, on_error)

        threading.Thread(target=worker, daemon=True).start()

    def _path_row(self, parent, label, variable, command):
        frame = tk.Frame(parent, bg="#0b1220")
        frame.pack(fill="x", pady=5)
        tk.Label(frame, text=label, bg="#0b1220", fg="#aab9ce", font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=(0, 5))
        row = tk.Frame(frame, bg="#0b1220")
        row.pack(fill="x")
        ttk.Entry(row, textvariable=variable).pack(side="left", fill="x", expand=True, ipady=5)
        self._button(row, "Browse", command, "#34445e").pack(side="left", padx=(8, 0))

    @staticmethod
    def _button(parent, label, command, color):
        return tk.Button(parent, text=label, command=command, bg=color, fg="white", activebackground=color, activeforeground="white", relief="flat", cursor="hand2", padx=12, pady=7, font=("Segoe UI", 9, "bold"))

    def _choose_root(self):
        value = filedialog.askdirectory(title="Select website document root")
        if value:
            self.root_path.set(value)

    def _choose_baseline(self):
        APP_HOME.joinpath("baselines").mkdir(parents=True, exist_ok=True)
        value = filedialog.asksaveasfilename(title="Choose baseline location outside webroot", initialfile="webroot.json", defaultextension=".json", filetypes=[("JSON", "*.json")])
        if value:
            self.baseline_path.set(value)

    def _selected_root(self) -> Path:
        raw = self.root_path.get().strip()
        if not raw:
            raise ValueError("Select a website or application directory first.")
        root = Path(raw).expanduser().resolve(strict=True)
        if not root.is_dir():
            raise ValueError("Selected path is not a directory.")
        return root

    def _log(self, message: str):
        stamp = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
        self.output.insert("end", f"[{stamp}] {message}\n")
        self.output.see("end")

    def _show_report(self, report: dict):
        if report.get("baseline_result"):
            self._log("Trusted baseline created: " + json.dumps(report["baseline_result"], ensure_ascii=False))
            self.status.set("Trusted baseline created")
            return
        findings = report.get("findings", [])
        counts = {level: sum(1 for item in findings if item.get("severity") == level) for level in ("critical", "high", "medium", "low")}
        self._log(f"Scan complete · {report.get('files_scanned', 0)} files · {len(findings)} findings · " + ", ".join(f"{k.upper()} {v}" for k, v in counts.items()))
        skipped = report.get("skipped", {})
        skipped_total = sum(value for value in skipped.values() if isinstance(value, int))
        if skipped_total:
            self._log("Coverage note · " + ", ".join(f"{key}: {value}" for key, value in skipped.items() if value))
        self._log("Credential checks use variable context and entropy; secret values are never printed in findings.")
        for item in findings[:250]:
            self._log(f"{item.get('severity', 'info').upper():8} {item.get('path', '')} — {item.get('title', '')}")
        if len(findings) > 250:
            self._log(f"Output truncated to 250 findings; full report is saved separately.")
        APP_HOME.joinpath("reports").mkdir(parents=True, exist_ok=True)
        out = APP_HOME / "reports" / f"webroot-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
        write_json(out, report)
        self._log(f"Report saved: {out}")
        self.status.set(f"Scan completed · {len(findings)} finding(s)")

    def _background(self, task):
        def run():
            try:
                result = task()
                self.root.after(0, lambda: self._show_report(result) if isinstance(result, dict) and "findings" in result else self._log(json.dumps(result, indent=2)))
            except Exception as exc:
                self.root.after(0, lambda: (self._log(f"ERROR: {exc}"), self.status.set("Operation failed")))
        threading.Thread(target=run, daemon=True).start()

    def run_scan(self):
        try:
            root = self._selected_root()
        except Exception as exc:
            messagebox.showerror("Select directory", str(exc)); return
        self.status.set("Scanning locally…")
        self._log(f"Starting local scan: {root}")
        self._background(lambda: scan_root(str(root)))

    def make_baseline(self):
        try:
            root = self._selected_root()
            baseline = self.baseline_path.get().strip()
            if not baseline:
                raise ValueError("Choose a baseline path outside the webroot.")
        except Exception as exc:
            messagebox.showerror("Baseline setup", str(exc)); return
        if not messagebox.askyesno("Create trusted baseline", "A baseline records the current file hashes as a trust reference. Create it only after reviewing the website and confirming it is clean. Continue?"):
            return
        self.status.set("Reviewing directory before baseline…")
        def task():
            result = create_baseline(str(root), baseline, force=False)
            return {"findings": [], "files_scanned": result["files_baselined"], "baseline_result": result}
        self._log("Baseline creation requested. Critical/high findings and coverage gaps block creation.")
        self._background(task)

    def compare(self):
        try:
            root = self._selected_root()
            baseline_path = Path(self.baseline_path.get()).expanduser()
            if not baseline_path.is_file():
                raise FileNotFoundError("Baseline not found. Create and review a trusted baseline first.")
        except Exception as exc:
            messagebox.showerror("Baseline required", str(exc)); return
        def task():
            report = scan_root(str(root))
            baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
            report["integrity"] = compare_baseline(report, baseline)
            for event in report["integrity"].get("events", []):
                report["findings"].append({"severity": event["severity"], "path": event["path"], "title": f"Integrity change: {event['event']}"})
            return report
        self.status.set("Comparing current files with trusted baseline…")
        self._background(task)

    def start_monitor(self):
        if self.monitor_thread and self.monitor_thread.is_alive():
            return
        try:
            root = self._selected_root()
            baseline_path = Path(self.baseline_path.get()).expanduser()
            if not baseline_path.is_file():
                raise FileNotFoundError("Create a trusted baseline before starting continuous monitoring.")
            interval = max(30, min(int(self.interval.get()), 86400))
        except Exception as exc:
            messagebox.showerror("Monitor setup", str(exc)); return
        self.monitor_stop.clear()
        self.status.set("Continuous monitoring active")
        self._log(f"Monitoring {root} every {interval} seconds. No changes will be made to files.")
        def loop():
            baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
            events_path = APP_HOME / "events" / "webroot-events.jsonl"
            events_path.parent.mkdir(parents=True, exist_ok=True)
            seen: set[str] = set()
            while not self.monitor_stop.is_set():
                try:
                    report = scan_root(str(root))
                    delta = compare_baseline(report, baseline)
                    active = list(delta.get("events", [])) + [{"event": "security_finding", "severity": f["severity"], "path": f["path"], "title": f["title"]} for f in report.get("findings", [])]
                    current = set()
                    for event in active:
                        key = json.dumps(event, sort_keys=True)
                        current.add(key)
                        if key not in seen:
                            record = {"timestamp": datetime.now().astimezone().isoformat(), **event}
                            with events_path.open("a", encoding="utf-8") as handle:
                                handle.write(json.dumps(record) + "\n")
                            self.root.after(0, lambda r=record: self._log("ALERT " + json.dumps(r, ensure_ascii=False)))
                    seen = current
                    self.root.after(0, lambda n=len(active): self.status.set(f"Monitoring active · {n} active event(s)"))
                except Exception as exc:
                    self.root.after(0, lambda e=str(exc): self._log(f"Monitor error: {e}"))
                self.monitor_stop.wait(interval)
            self.root.after(0, lambda: self.status.set("Monitoring stopped"))
        self.monitor_thread = threading.Thread(target=loop, daemon=True)
        self.monitor_thread.start()

    def stop_monitor(self):
        self.monitor_stop.set()
        self._log("Stop requested. The current scan will finish safely.")

    def _close(self):
        self.monitor_stop.set()
        self.root.destroy()


def main():
    root = tk.Tk()
    apply_app_icon(root)
    ShieldGuardApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
