
import tkinter as tk
from tkinter import ttk, messagebox
import subprocess
import sys
import json
import queue
from pathlib import Path

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

BASE_DIR = Path(__file__).resolve().parent
MAIN_FILE = BASE_DIR / "main.py"
MONITOR_DIR = BASE_DIR / "monitored_files"
BASELINE_FILE = BASE_DIR / "baseline.json"
REPORT_DIR = BASE_DIR / "reports"
HISTORY_FILE = BASE_DIR / "history.json"


class FileChangeHandler(FileSystemEventHandler):

    def __init__(self, event_queue):
        self.event_queue = event_queue

    def on_any_event(self, event):
        if event.is_directory:
            return

        if event.event_type not in ("created", "modified", "deleted", "moved"):
            return

        self.event_queue.put(
            f"{event.event_type.upper()}: {event.src_path}"
        )


class FileIntegrityDashboard:

    def __init__(self, root):
        self.root = root
        self.root.title("SENTINEL | File Integrity Monitor")
        self.root.geometry("950x680")
        self.root.minsize(750, 550)
        self.root.configure(bg="#101820")

        self.observer = None
        self.event_queue = queue.Queue()
        self.monitoring = False
        self.scan_pending = False

        self.create_widgets()
        self.root.after(300, self.process_events)
        self.root.protocol("WM_DELETE_WINDOW", self.close_app)

    def create_widgets(self):

        tk.Label(
            self.root,
            text="SENTINEL",
            font=("Arial", 28, "bold"),
            fg="#00E5A8",
            bg="#101820"
        ).pack(pady=(20, 0))

        tk.Label(
            self.root,
            text="SHA-256 FILE INTEGRITY MONITOR",
            font=("Arial", 11),
            fg="white",
            bg="#101820"
        ).pack(pady=5)

        self.status = tk.Label(
            self.root,
            text="SYSTEM READY",
            font=("Arial", 14, "bold"),
            fg="#00E5A8",
            bg="#101820"
        )
        self.status.pack(pady=12)

        # Security statistics panel
        stats_frame = tk.Frame(self.root, bg="#101820")
        stats_frame.pack(fill="x", padx=25, pady=10)

        self.stat_labels = {}

        statistics = [
            ("MONITORED FILES", "total"),
            ("MODIFIED FILES", "modified"),
            ("DELETED FILES", "deleted"),
            ("NEW FILES", "new")
        ]

        for index, (title, key) in enumerate(statistics):
            card = tk.Frame(
                stats_frame,
                bg="#1B2A38",
                padx=15,
                pady=12
            )
            card.grid(row=0, column=index, padx=5, sticky="nsew")

            tk.Label(
                card,
                text=title,
                bg="#1B2A38",
                fg="white",
                font=("Arial", 9, "bold")
            ).pack()

            value = tk.Label(
                card,
                text="0",
                bg="#1B2A38",
                fg="#00E5A8",
                font=("Arial", 22, "bold")
            )
            value.pack(pady=5)

            self.stat_labels[key] = value

            stats_frame.grid_columnconfigure(index, weight=1)


        button_frame = tk.Frame(self.root, bg="#101820")
        button_frame.pack(pady=10)

        ttk.Button(
            button_frame,
            text="CREATE BASELINE",
            command=self.create_baseline
        ).grid(row=0, column=0, padx=6, pady=5)

        ttk.Button(
            button_frame,
            text="SCAN FILES",
            command=self.scan_files
        ).grid(row=0, column=1, padx=6, pady=5)

        self.start_button = ttk.Button(
            button_frame,
            text="START MONITORING",
            command=self.start_monitoring
        )
        self.start_button.grid(row=0, column=2, padx=6, pady=5)

        self.stop_button = ttk.Button(
            button_frame,
            text="STOP MONITORING",
            command=self.stop_monitoring,
            state="disabled"
        )
        self.stop_button.grid(row=0, column=3, padx=6, pady=5)

        ttk.Button(
            button_frame,
            text="VIEW LATEST REPORT",
            command=self.view_report
        ).grid(row=1, column=0, columnspan=4, pady=8)

        result_frame = tk.Frame(
            self.root,
            bg="#1B2A38"
        )
        result_frame.pack(
            fill="both",
            expand=True,
            padx=25,
            pady=15
        )
        ttk.Button(
            button_frame,
            text="VIEW SCAN HISTORY",
            command=self.view_history
        ).grid(row=2, column=0, columnspan=4, pady=8)

        tk.Label(
            result_frame,
            text="SECURITY ACTIVITY LOG",
            font=("Arial", 14, "bold"),
            fg="white",
            bg="#1B2A38"
        ).pack(pady=12)

        self.output = tk.Text(
            result_frame,
            bg="#0B1218",
            fg="#00E5A8",
            font=("Consolas", 10),
            wrap="word",
            relief="flat"
        )
        self.output.pack(
            fill="both",
            expand=True,
            padx=15,
            pady=15
        )

        tk.Label(
            self.root,
            text="Python | SHA-256 | Watchdog",
            fg="#AAB7B8",
            bg="#101820"
        ).pack(pady=8)

    def log(self, text):
        self.output.insert(tk.END, text + "\n")
        self.output.see(tk.END)

    def run_command(self, command):

        try:
            result = subprocess.run(
                [sys.executable, str(MAIN_FILE), command],
                capture_output=True,
                text=True,
                cwd=BASE_DIR,
                timeout=30
            )

            if result.returncode != 0:
                error = result.stderr.strip() or result.stdout.strip()
                messagebox.showerror(
                    "Application Error",
                    error or "Command failed."
                )
                return None

            return result.stdout

        except (OSError, subprocess.TimeoutExpired) as error:
            messagebox.showerror("Error", str(error))
            return None

    def create_baseline(self):

        output = self.run_command("baseline")

        if output is not None:
            self.status.config(
                text="BASELINE CREATED",
                fg="#00E5A8"
            )
            self.log(output)
            self.update_statistics()
    def scan_files(self):

        output = self.run_command("check")

        if output is not None:
            self.show_scan_result(output)

    def show_scan_result(self, output):

        self.log("\n--- INTEGRITY SCAN ---")
        self.log(output)
        self.save_latest_scan_to_history()

        if "WARNING" in output:
            self.status.config(
                text="THREATS DETECTED",
                fg="#FF5555"
            )
            messagebox.showwarning(
                "Security Alert",
                "File changes have been detected!\nCheck the activity log."
            )

        elif "CLEAN" in output:
            self.status.config(
                text="SYSTEM SECURE",
                fg="#00E5A8"
            )

        else:
            self.status.config(
                text="SCAN COMPLETED",
                fg="#F4C542"
            )
            self.update_statistics()

    def start_monitoring(self):

        if self.monitoring:
            return

        if not BASELINE_FILE.exists():
            messagebox.showerror(
                "Baseline Required",
                "Create a baseline before starting monitoring."
            )
            return

        try:
            handler = FileChangeHandler(self.event_queue)

            self.observer = Observer()
            self.observer.schedule(
                handler,
                str(MONITOR_DIR),
                recursive=True
            )
            self.observer.start()

            self.monitoring = True

            self.start_button.config(state="disabled")
            self.stop_button.config(state="normal")

            self.status.config(
                text="REAL-TIME MONITORING ACTIVE",
                fg="#00E5A8"
            )

            self.log("\n[MONITORING STARTED]")
            self.log("Watching: " + str(MONITOR_DIR))

        except OSError as error:
            self.observer = None
            self.monitoring = False
            messagebox.showerror("Monitoring Error", str(error))

    def stop_monitoring(self):

        if self.observer is not None:
            self.observer.stop()
            self.observer.join(timeout=5)
            self.observer = None

        self.monitoring = False
        self.scan_pending = False

        self.start_button.config(state="normal")
        self.stop_button.config(state="disabled")

        self.status.config(
            text="MONITORING STOPPED",
            fg="#F4C542"
        )

        self.log("\n[MONITORING STOPPED]")

    def process_events(self):

        changed = False

        while True:
            try:
                event = self.event_queue.get_nowait()
                self.log("[FILE EVENT] " + event)
                changed = True
            except queue.Empty:
                break

        if changed and self.monitoring and not self.scan_pending:
            self.scan_pending = True
            self.root.after(1200, self.automatic_scan)

        self.root.after(300, self.process_events)

    def automatic_scan(self):

        self.scan_pending = False

        if not self.monitoring:
            return

        output = self.run_command("check")

        if output is not None:
            self.show_scan_result(output)
        
    def update_statistics(self):

        total = 0
        modified = 0
        deleted = 0
        new = 0

        try:
            if BASELINE_FILE.exists():
                with open(BASELINE_FILE, "r", encoding="utf-8") as file:
                    baseline = json.load(file)

                total = len(baseline.get("files", {}))

            reports = sorted(
                REPORT_DIR.glob("report_*.json"),
                key=lambda p: p.stat().st_mtime,
                reverse=True
            )

            if reports:
                with open(reports[0], "r", encoding="utf-8") as file:
                    report = json.load(file)

                modified = len(report.get("modified_files", []))
                deleted = len(report.get("deleted_files", []))
                new = len(report.get("new_files", []))

                total = total - deleted + new

            self.stat_labels["total"].config(text=str(total))
            self.stat_labels["modified"].config(text=str(modified))
            self.stat_labels["deleted"].config(text=str(deleted))
            self.stat_labels["new"].config(text=str(new))

        except (OSError, ValueError, json.JSONDecodeError) as error:
            self.log("Statistics error: " + str(error))


    def view_report(self):

        reports = sorted(
            REPORT_DIR.glob("report_*.json"),
            key=lambda p: p.stat().st_mtime,
            reverse=True
        )

        if not reports:
            messagebox.showinfo(
                "Reports",
                "No scan reports available yet."
            )
            return

        try:
            with open(reports[0], "r", encoding="utf-8") as file:
                report = json.load(file)

            self.log("\n--- LATEST SECURITY REPORT ---")
            self.log(json.dumps(report, indent=4))

        except (OSError, json.JSONDecodeError) as error:
            messagebox.showerror("Report Error", str(error))

    def save_latest_scan_to_history(self):

        reports = sorted(
            REPORT_DIR.glob("report_*.json"),
            key=lambda p: p.stat().st_mtime,
            reverse=True
        )

        if not reports:
            return

        try:
            with open(reports[0], "r", encoding="utf-8") as file:
                report = json.load(file)

            self.save_scan_history(report)

        except (OSError, json.JSONDecodeError) as error:
            self.log("Report history error: " + str(error))


    def save_scan_history(self, report):

        try:
            history = []

            if HISTORY_FILE.exists():
                with open(HISTORY_FILE, "r", encoding="utf-8") as file:
                    history = json.load(file)

            if not isinstance(history, list):
                history = []

            history.append(report)

            with open(HISTORY_FILE, "w", encoding="utf-8") as file:
                json.dump(history, file, indent=4)

        except (OSError, ValueError, json.JSONDecodeError) as error:
            self.log("History error: " + str(error))

    def view_history(self):

        if not HISTORY_FILE.exists():
            self.log("No scan history available.")
            return

        try:
            with open(HISTORY_FILE, "r", encoding="utf-8") as file:
                history = json.load(file)

            self.log("\n--- SECURITY SCAN HISTORY ---")

            for index, report in enumerate(history, start=1):
                self.log(f"\nSCAN {index}")
                self.log("Time: " + report.get("scan_time", "Unknown"))
                self.log("Status: " + report.get("status", "Unknown"))
                self.log("Modified: " + str(report.get("modified_files", [])))
                self.log("Deleted: " + str(report.get("deleted_files", [])))
                self.log("New: " + str(report.get("new_files", [])))

        except (OSError, ValueError, json.JSONDecodeError) as error:
            messagebox.showerror("History Error", str(error))


    def close_app(self):

        self.stop_monitoring()
        self.root.destroy()


if __name__ == "__main__":

    root = tk.Tk()
    app = FileIntegrityDashboard(root)
    root.mainloop()
