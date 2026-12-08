"""The window. Order of use (top to bottom, matching the flowchart on the left):
    1. choose storage space -> 2. pick a drive -> identification / methods / safety ->
    confirm -> sanitize -> verify -> certificate.
Contains no sanitization logic and no platform code - it only calls the other modules."""
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

from . import config as C
from .backends import get_backend
from .certificate import verify_certificate
from .job import Job
from .method_checker import job_feasibility, methods_for, recommended
from .safety import required_phrase, safety_check
from .utils import human, is_admin

COL = {"pending": "#d9d9d9", "run": "#6db3ff", "ok": "#8be3a0", "warn": "#ffd166", "fail": "#ff7b7b"}
BOX_H, STEP_GAP = 36, 56


def can_operate():
    return is_admin() or "--noadmin" in sys.argv


class FlowChart(tk.Canvas):
    def __init__(self, parent):
        super().__init__(parent, width=230, height=len(C.STEPS) * STEP_GAP + 10, bg="white",
                         highlightthickness=0)
        self.boxes = []
        for i, s in enumerate(C.STEPS):
            y = 10 + i * STEP_GAP
            r = self.create_rectangle(15, y, 215, y + BOX_H, fill=COL["pending"], outline="#555", width=2)
            self.create_text(115, y + BOX_H // 2, text=s, font=("Segoe UI", 10, "bold"))
            self.boxes.append(r)
            if i < len(C.STEPS) - 1:
                self.create_line(115, y + BOX_H, 115, y + STEP_GAP, arrow=tk.LAST, width=2, fill="#555")

    def set(self, i, state):
        self.itemconfig(self.boxes[i], fill=COL[state])

    def reset(self, upto=0):
        """Mark steps before `upto` as done, the rest as pending."""
        for i in range(len(C.STEPS)):
            self.set(i, "ok" if i < upto else "pending")


class App(tk.Tk):
    def __init__(self, startup_report=None):
        super().__init__()
        self.title(f"{C.APP} - {C.VERSION}")
        self.geometry("1200x800")
        self.minsize(1100, 720)
        self.backend = get_backend()
        self.q = queue.Queue()
        self.drives, self.rows = {}, {}
        self.sel, self.sel_feasible, self.method = None, False, None
        self.last_cert_path, self.extra_dir, self.running = None, None, False

        left = ttk.Frame(self, padding=8)
        left.pack(side="left", fill="y")
        ttk.Label(left, text="PROCESS FLOW", font=("Segoe UI", 11, "bold")).pack()
        self.flow = FlowChart(left)
        self.flow.pack()
        right = ttk.Frame(self, padding=8)
        right.pack(side="left", fill="both", expand=True)

        if C.POLICY["dry_run"]:
            tk.Label(right, text="DRY RUN MODE - nothing will be modified on any drive", bg="#ffd166",
                     font=("Segoe UI", 10, "bold")).pack(fill="x", pady=(0, 4))
        if C.POLICY["allow_internal"]:
            tk.Label(right, text="--allow-internal: INTERNAL drives can be selected (typed confirmation required)",
                     bg="#ff7b7b", font=("Segoe UI", 10, "bold")).pack(fill="x", pady=(0, 4))

        # ---- 1. storage space
        f0 = ttk.LabelFrame(right, text=" 1. Choose how much storage space to sanitize "
                                        "(overwrite method; hardware methods always do the whole drive) ", padding=6)
        f0.pack(fill="x")
        self.mode = tk.StringVar(value="256")
        self.custom = tk.StringVar(value="512")
        for text, val in (("256 MB (quick demo)", "256"), ("1 GB", "1024"), ("Full drive (slow)", "full")):
            ttk.Radiobutton(f0, text=text, value=val, variable=self.mode,
                            command=self.on_region).pack(side="left", padx=6)
        ttk.Radiobutton(f0, text="Custom:", value="custom", variable=self.mode,
                        command=self.on_region).pack(side="left", padx=(6, 0))
        ce = ttk.Entry(f0, textvariable=self.custom, width=7)
        ce.pack(side="left")
        ce.bind("<KeyRelease>", lambda e: (self.mode.set("custom"), self.on_region()))
        ttk.Label(f0, text="MB").pack(side="left")

        # ---- 2. drives
        f1 = ttk.LabelFrame(right, text=" 2. Select the drive ", padding=6)
        f1.pack(fill="x", pady=(4, 0))
        self.tree = ttk.Treeview(f1, columns=("disk", "type", "size", "model", "serial", "status"),
                                 show="headings", height=4, selectmode="browse")
        for c, w in (("disk", 110), ("type", 160), ("size", 80), ("model", 160), ("serial", 120), ("status", 300)):
            self.tree.heading(c, text="Drive" if c == "disk" else c.capitalize())
            self.tree.column(c, width=w, anchor="w")
        self.tree.tag_configure("ok", foreground="#0a7a2f")
        self.tree.tag_configure("bad", foreground="#b00020")
        self.tree.pack(side="left", fill="x", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        ttk.Button(f1, text="Rescan", command=self.scan).pack(side="left", padx=6, anchor="n")

        # ---- identification
        f2 = ttk.LabelFrame(right, text=" Drive identification ", padding=6)
        f2.pack(fill="x", pady=4)
        self.details = tk.Text(f2, height=5, font=("Consolas", 10), state="disabled", bg="#f7f7f7")
        self.details.pack(fill="x")

        # ---- methods + feasibility
        f3 = ttk.LabelFrame(right, text=" Sanitization methods and feasibility (click one to choose it) ", padding=6)
        f3.pack(fill="x")
        self.mtree = ttk.Treeview(f3, columns=("m", "n", "s", "r"), show="headings", height=7, selectmode="browse")
        for c, t, w in (("m", "Method", 260), ("n", "NIST", 60), ("s", "Status", 110), ("r", "Reason", 480)):
            self.mtree.heading(c, text=t)
            self.mtree.column(c, width=w, anchor="w")
        self.mtree.tag_configure("avail", foreground="#0a7a2f")
        self.mtree.tag_configure("no", foreground="#b00020")
        self.mtree.tag_configure("plan", foreground="#9a6700")
        self.mtree.pack(fill="x")
        self.mtree.bind("<<TreeviewSelect>>", self.on_method)
        self.banner = tk.Label(f3, text="Select a drive to see whether the job can be done.",
                               font=("Segoe UI", 11, "bold"), anchor="w", pady=4)
        self.banner.pack(fill="x")

        # ---- run controls
        f4 = ttk.LabelFrame(right, text=" Run ", padding=6)
        f4.pack(fill="x", pady=4)
        ttk.Label(f4, text="Operator:").grid(row=0, column=0)
        self.operator = ttk.Entry(f4, width=20)
        self.operator.insert(0, C.AUTHORS)
        self.operator.grid(row=0, column=1, padx=4)
        self.start = ttk.Button(f4, text="Start sanitization...", command=self.start_job, state="disabled")
        self.start.grid(row=0, column=2, padx=8)
        ttk.Button(f4, text="Extra certificate folder...", command=self.pick_extra).grid(row=0, column=3)
        ttk.Button(f4, text="Verify a certificate...", command=self.verify_cert).grid(row=0, column=4, padx=6)
        self.open_btn = ttk.Button(f4, text="Open certificate", command=self.open_cert, state="disabled")
        self.open_btn.grid(row=0, column=5)

        self.plabel = ttk.Label(right, text="Idle")
        self.plabel.pack(anchor="w")
        self.pbar = ttk.Progressbar(right, maximum=100)
        self.pbar.pack(fill="x")
        self.logbox = tk.Text(right, height=6, font=("Consolas", 9), state="disabled",
                              bg="#101418", fg="#d8e1e8")
        self.logbox.pack(fill="both", expand=True, pady=(4, 0))

        for line in (startup_report or []):
            self.log(line)
        self.on_region()
        self.after(100, self.poll)
        self.after(400, self.scan)

    # ---- helpers
    def log(self, text):
        self.logbox.config(state="normal")
        self.logbox.insert("end", datetime.now().strftime("%H:%M:%S ") + text + "\n")
        self.logbox.see("end")
        self.logbox.config(state="disabled")

    @staticmethod
    def set_text(widget, text):
        widget.config(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.config(state="disabled")

    def pick_extra(self):
        p = filedialog.askdirectory(title="Also save a copy of the certificate to this folder")
        if p:
            self.extra_dir = p
            self.log("Extra certificate copy will be saved to: " + p)

    # ---- step 1: storage space
    def region_request(self):
        """'full', a positive number of MB, or None if the input is invalid."""
        m = self.mode.get()
        if m == "full":
            return "full"
        try:
            mb = int(self.custom.get()) if m == "custom" else int(m)
        except ValueError:
            return None
        return mb if mb > 0 else None

    def resolve_region(self, d):
        """(bytes to sanitize, covers_whole_drive). Hardware methods always cover the whole drive."""
        if self.method and self.method["kind"] != "overwrite":
            return d["size"], True
        req = self.region_request()
        n = d["size"] if req == "full" else min(req * 1048576, d["size"])
        n -= n % d["sector"]
        return n, n == d["size"]

    def on_region(self):
        if self.running:
            return
        hardware = bool(self.method and self.method["kind"] != "overwrite")
        valid = hardware or self.region_request() is not None
        self.flow.set(C.STEP_REGION, "ok" if valid else "fail")
        self.refresh_start()

    def refresh_start(self):
        hardware = bool(self.method and self.method["kind"] != "overwrite")
        ok = (self.sel is not None and self.sel_feasible and can_operate() and not self.running
              and self.method is not None and self.method["status"] == "AVAILABLE"
              and (hardware or self.region_request() is not None))
        self.start.config(state="normal" if ok else "disabled")

    # ---- steps 2-5: detect, identify, methods, safety
    def scan(self):
        if self.running:
            return
        self.flow.reset(1)
        self.on_region()
        self.flow.set(C.STEP_DETECT, "run")
        self.update_idletasks()
        try:
            drives = self.backend.scan()
        except Exception as e:  # noqa
            self.flow.set(C.STEP_DETECT, "fail")
            self.log("Detection error: " + str(e))
            return
        self.tree.delete(*self.tree.get_children())
        self.mtree.delete(*self.mtree.get_children())
        self.drives, self.rows = {}, {}
        self.sel, self.sel_feasible, self.method = None, False, None
        for d in drives:
            ok, why = safety_check(d)
            iid = self.tree.insert("", "end", tags=("ok" if ok else "bad",), values=(
                d["path"].replace("\\\\.\\", ""), d["type"], human(d["size"]), d["model"][:26], d["serial"][:18],
                ("ALLOWED - " if ok else "BLOCKED - ") + why))
            self.drives[iid] = d
        self.flow.set(C.STEP_DETECT, "ok")
        self.refresh_start()
        self.log(f"Scan complete: {len(drives)} drive(s) found, "
                 f"{sum(1 for d in drives if safety_check(d)[0])} permitted as targets.")

    def on_select(self, _=None):
        if self.running:
            return
        s = self.tree.selection()
        if not s:
            return
        d = self.sel = self.drives[s[0]]
        self.flow.reset(C.STEP_IDENTIFY)
        self.flow.set(C.STEP_IDENTIFY, "ok")
        self.set_text(self.details,
                      f"Device path : {d['path']}\nType        : {d['type']}   (bus: {d['bus'] or 'n/a'})\n"
                      f"Model       : {d['model']}\nSerial      : {d['serial'] or 'n/a'}\n"
                      f"Capacity    : {human(d['size'])}   Mounts/letters: {', '.join(d['letters']) or 'none'}")
        self.update_idletasks()
        caps = self.backend.probe(d)                      # asks the drive what it supports (Linux)
        for e in caps.get("errors", []):
            self.log("Capability probe: " + e)
        rows = methods_for(d, caps)
        self.mtree.delete(*self.mtree.get_children())
        self.rows = {}
        for r in rows:
            tag = {"AVAILABLE": "avail", "NOT SUPPORTED": "no"}.get(r["status"], "plan")
            iid = self.mtree.insert("", "end", tags=(tag,), values=(r["name"], r["nist"], r["status"], r["reason"]))
            self.rows[iid] = r
        feasible, msg = job_feasibility(d, rows)
        self.sel_feasible = feasible
        self.flow.set(C.STEP_METHODS, "ok" if rows else "fail")
        self.flow.set(C.STEP_SAFETY, "ok" if feasible else "fail")
        self.banner.config(fg="#0a7a2f" if feasible else "#b00020", text=msg)
        rec = recommended(rows)
        self.method = None
        if rec and feasible:
            for iid, r in self.rows.items():
                if r["id"] == rec["id"]:
                    self.mtree.selection_set(iid)
        self.on_region()
        if feasible and not can_operate():
            self.log("Not running as Administrator/root - sanitization disabled.")

    def on_method(self, _=None):
        s = self.mtree.selection()
        self.method = self.rows.get(s[0]) if s else None
        self.on_region()

    # ---- step 6: confirmation, then start the job
    def start_job(self):
        d, m = self.sel, self.method
        if not d or not m:
            return
        n, full = self.resolve_region(d)
        if n <= 0:
            messagebox.showerror("Storage space", "The chosen storage space is too small for this drive.")
            return
        phrase = required_phrase(d)
        self.flow.set(C.STEP_CONFIRM, "run")
        win = tk.Toplevel(self)
        win.title("Confirm destructive operation")
        win.grab_set()
        tk.Label(win, fg="#b00020", font=("Segoe UI", 11, "bold"), justify="left", padx=14, pady=10,
                 text=("DRY RUN - nothing will be modified\n\n" if C.POLICY["dry_run"] else "") +
                      f"{m['name']}\nALL DATA IN {'THE WHOLE DRIVE' if full else 'THE FIRST ' + human(n)} WILL BE DESTROYED"
                      f"{'' if full else '  (partial wipe)'}\n\n"
                      f"{d['path']}   {d['model']}\n{human(d['size'])}   serial {d['serial'] or 'n/a'}\n"
                      f"Mounts/letters: {', '.join(d['letters']) or 'none'}").pack()
        tk.Label(win, text=f"Type  {phrase}  to confirm:").pack()
        var = tk.StringVar()
        ent = ttk.Entry(win, textvariable=var, width=30)
        ent.pack(pady=4)
        ent.focus()
        res = {"go": False}
        go = ttk.Button(win, text="Erase", state="disabled",
                        command=lambda: (res.update(go=True), win.destroy()))
        var.trace_add("write", lambda *_: go.config(state="normal" if var.get() == phrase else "disabled"))
        go.pack(side="left", padx=20, pady=10)
        ttk.Button(win, text="Cancel", command=win.destroy).pack(side="right", padx=20, pady=10)
        self.wait_window(win)
        if not res["go"]:
            self.flow.set(C.STEP_CONFIRM, "fail")
            self.log("User cancelled at confirmation step.")
            return
        self.flow.set(C.STEP_CONFIRM, "ok")
        self.running = True
        self.start.config(state="disabled")
        self.open_btn.config(state="disabled")
        job = Job(d, m, n, full, self.operator.get(), lambda *a: self.q.put(a), backend=self.backend,
                  dry_run=C.POLICY["dry_run"], extra_cert_dir=self.extra_dir)
        threading.Thread(target=job.run, daemon=True).start()

    # ---- UI updates coming from the worker thread
    def poll(self):
        try:
            while True:
                m = self.q.get_nowait()
                if m[0] == "step":
                    self.flow.set(m[1], m[2])
                elif m[0] == "log":
                    self.log(m[1])
                elif m[0] == "progress":
                    self.plabel.config(text=f"{m[1]}: {m[2]}%")
                    self.pbar["value"] = m[2]
                elif m[0] == "done":
                    self.finish(m[1])
        except queue.Empty:
            pass
        self.after(100, self.poll)

    def finish(self, info):
        self.running = False
        self.pbar["value"] = 100
        self.plabel.config(text="Finished: " + info["result"])
        self.last_cert_path = info["paths"].get("drive") or info["paths"].get("local")
        self.log(f"RESULT: {info['result']}")
        for k, p in info["paths"].items():
            self.log(f"Certificate saved ({k}): {p}")
        self.log(f"Certificate SHA-256: {info['hash']}")
        self.open_btn.config(state="normal" if self.last_cert_path else "disabled")
        cert = info["cert"]
        msg = f"Result: {info['result']}\n\n" + (
            "Issues:\n- " + "\n- ".join(cert["errors"]) if cert["errors"] else "No errors.")
        st = cert.get("drive_state_after")
        if st:
            msg += "\n\nDrive state: " + (("brand-new (no user data)") if st["factory_fresh"] else "NOT empty - see certificate")
        if "drive" in info["paths"]:
            msg += f"\nCertificate saved on the drive: {info['paths']['drive']}"
        elif "local" in info["paths"]:
            msg += f"\nCertificate saved on this computer: {info['paths']['local']}"
        messagebox.showinfo("Sanitization finished", msg)
        self.scan()

    def open_cert(self):
        if self.last_cert_path:
            txt = self.last_cert_path.replace(".json", ".txt")
            target = txt if os.path.exists(txt) else self.last_cert_path
            if os.name == "nt":
                os.startfile(target)
            else:
                subprocess.Popen(["xdg-open", target])

    def verify_cert(self):
        p = filedialog.askopenfilename(title="Select certificate .json", filetypes=[("Certificate", "*.json")])
        if p:
            res = verify_certificate(p)
            allok = all(ok for ok, _ in res)
            (messagebox.showinfo if allok else messagebox.showerror)(
                "Certificate verification", ("AUTHENTIC / UNMODIFIED\n\n" if allok else "TAMPERED OR INVALID\n\n")
                + "\n".join(("[OK] " if ok else "[!!] ") + m for ok, m in res))
