"""The window. Order of use (top to bottom, matching the flowchart on the left):
    1. choose storage space  ->  2. pick a drive  ->  identification / methods / safety  ->
    confirm  ->  sanitize  ->  verify  ->  certificate.
Contains no sanitization logic - it only calls the other modules."""
import os
import queue
import sys
import threading
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

from . import config as C
from .certificate import verify_certificate
from .identification import scan_drives
from .job import Job
from .method_checker import job_feasibility, methods_for
from .safety import safety_check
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
        self.geometry("1200x780")
        self.minsize(1100, 700)
        self.q = queue.Queue()
        self.drives, self.sel, self.sel_feasible, self.last_cert_path = {}, None, False, None
        self.running = False

        left = ttk.Frame(self, padding=8)
        left.pack(side="left", fill="y")
        ttk.Label(left, text="PROCESS FLOW", font=("Segoe UI", 11, "bold")).pack()
        self.flow = FlowChart(left)
        self.flow.pack()
        right = ttk.Frame(self, padding=8)
        right.pack(side="left", fill="both", expand=True)

        # ---- 1. storage space
        f0 = ttk.LabelFrame(right, text=" 1. Choose how much storage space to sanitize ", padding=6)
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
        f1 = ttk.LabelFrame(right, text=" 2. Select the drive (USB / virtual test drives only) ", padding=6)
        f1.pack(fill="x", pady=(4, 0))
        self.tree = ttk.Treeview(f1, columns=("disk", "type", "size", "model", "serial", "status"),
                                 show="headings", height=4, selectmode="browse")
        for c, w in (("disk", 50), ("type", 170), ("size", 80), ("model", 180), ("serial", 140), ("status", 300)):
            self.tree.heading(c, text=c.capitalize())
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
        f3 = ttk.LabelFrame(right, text=" Sanitization methods and feasibility ", padding=6)
        f3.pack(fill="x")
        self.mtree = ttk.Treeview(f3, columns=("m", "n", "s", "r"), show="headings", height=7)
        for c, t, w in (("m", "Method", 230), ("n", "NIST level", 190), ("s", "Status", 170), ("r", "Reason", 360)):
            self.mtree.heading(c, text=t)
            self.mtree.column(c, width=w, anchor="w")
        self.mtree.tag_configure("avail", foreground="#0a7a2f")
        self.mtree.tag_configure("no", foreground="#b00020")
        self.mtree.tag_configure("plan", foreground="#9a6700")
        self.mtree.pack(fill="x")
        self.banner = tk.Label(f3, text="Select a drive to see whether the job can be done.",
                               font=("Segoe UI", 11, "bold"), anchor="w", pady=4)
        self.banner.pack(fill="x")

        # ---- run controls
        f4 = ttk.LabelFrame(right, text=" Run ", padding=6)
        f4.pack(fill="x", pady=4)
        ttk.Label(f4, text="Operator:").grid(row=0, column=0)
        self.operator = ttk.Entry(f4, width=22)
        self.operator.insert(0, C.AUTHORS)
        self.operator.grid(row=0, column=1, padx=4)
        self.start = ttk.Button(f4, text="Start sanitization...", command=self.start_job, state="disabled")
        self.start.grid(row=0, column=2, padx=10)
        ttk.Button(f4, text="Verify a certificate...", command=self.verify_cert).grid(row=0, column=3)
        self.open_btn = ttk.Button(f4, text="Open certificate", command=self.open_cert, state="disabled")
        self.open_btn.grid(row=0, column=4, padx=6)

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
        """Return (bytes to overwrite, covers_whole_drive) for drive d."""
        req = self.region_request()
        n = d["size"] if req == "full" else min(req * 1048576, d["size"])
        n -= n % d["sector"]
        return n, n == d["size"]

    def on_region(self):
        if self.running:
            return
        valid = self.region_request() is not None
        self.flow.set(C.STEP_REGION, "ok" if valid else "fail")
        self.refresh_start()

    def refresh_start(self):
        ok = (self.sel is not None and self.sel_feasible and can_operate()
              and self.region_request() is not None and not self.running)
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
            drives = scan_drives()
        except Exception as e:  # noqa
            self.flow.set(C.STEP_DETECT, "fail")
            self.log("Detection error: " + str(e))
            return
        self.tree.delete(*self.tree.get_children())
        self.mtree.delete(*self.mtree.get_children())
        self.drives, self.sel, self.sel_feasible = {}, None, False
        for d in drives:
            ok, why = safety_check(d)
            iid = self.tree.insert("", "end", tags=("ok" if ok else "bad",), values=(
                d["number"], d["type"], human(d["size"]), d["model"][:28], d["serial"][:20],
                ("ALLOWED - " if ok else "BLOCKED - ") + why))
            self.drives[iid] = d
        self.flow.set(C.STEP_DETECT, "ok")
        self.refresh_start()
        self.log(f"Scan complete: {len(drives)} disk(s) found, "
                 f"{sum(1 for d in drives if safety_check(d)[0])} permitted as test targets.")

    def on_select(self, _=None):
        if self.running:
            return
        s = self.tree.selection()
        if not s:
            return
        d = self.sel = self.drives[s[0]]
        self.flow.reset(C.STEP_IDENTIFY)
        self.on_region()
        self.flow.set(C.STEP_IDENTIFY, "ok")
        self.set_text(self.details,
                      f"Device path : {d['path']}\nType        : {d['type']}   (bus: {d['bus']})\n"
                      f"Model       : {d['model']}\nSerial      : {d['serial'] or 'n/a'}\n"
                      f"Capacity    : {human(d['size'])}   Partitions: {d['style']}   "
                      f"Drive letters: {', '.join(d['letters']) or 'none'}")
        self.mtree.delete(*self.mtree.get_children())
        for m, n, st, r in methods_for(d):
            tag = "avail" if st == "AVAILABLE" else "no" if st == "NOT SUPPORTED" else "plan"
            self.mtree.insert("", "end", tags=(tag,), values=(m, n, st, r))
        self.flow.set(C.STEP_METHODS, "ok")
        feasible, msg = job_feasibility(d)
        self.sel_feasible = feasible
        self.flow.set(C.STEP_SAFETY, "ok" if feasible else "fail")
        self.banner.config(fg="#0a7a2f" if feasible else "#b00020", text=msg)
        self.refresh_start()
        if feasible and not can_operate():
            self.log("Not running as Administrator - sanitization disabled.")

    # ---- step 6: confirmation, then start the job
    def start_job(self):
        d = self.sel
        if not d or self.region_request() is None:
            return
        n, full = self.resolve_region(d)
        if n <= 0:
            messagebox.showerror("Storage space", "The chosen storage space is too small for this drive.")
            return
        self.flow.set(C.STEP_CONFIRM, "run")
        win = tk.Toplevel(self)
        win.title("Confirm destructive operation")
        win.grab_set()
        tk.Label(win, fg="#b00020", font=("Segoe UI", 11, "bold"), justify="left", padx=14, pady=10,
                 text=f"ALL DATA IN THE FIRST {human(n)} WILL BE DESTROYED"
                      f"{'' if full else '  (partial wipe)'}\n\n"
                      f"{d['path']}   {d['model']}\n{human(d['size'])}   serial {d['serial']}\n"
                      f"Drive letters: {', '.join(d['letters']) or 'none'}").pack()
        tk.Label(win, text="Type ERASE to confirm:").pack()
        var = tk.StringVar()
        ent = ttk.Entry(win, textvariable=var)
        ent.pack(pady=4)
        ent.focus()
        res = {"go": False}
        go = ttk.Button(win, text="Erase", state="disabled",
                        command=lambda: (res.update(go=True), win.destroy()))
        var.trace_add("write", lambda *_: go.config(state="normal" if var.get() == "ERASE" else "disabled"))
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
        job = Job(d, n, full, self.operator.get(), lambda *a: self.q.put(a))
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
        self.last_cert_path = info["paths"].get("usb") or info["paths"].get("local")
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
            msg += ("\n\nDrive state: " + ("brand-new (only essential system entries, no user data)"
                                          if st["factory_fresh"] else "NOT empty - see certificate"))
        if "usb" in info["paths"]:
            msg += f"\nCertificate saved on the USB: {info['paths']['usb']}"
        messagebox.showinfo("Sanitization finished", msg)
        self.scan()

    def open_cert(self):
        if self.last_cert_path:
            txt = self.last_cert_path.replace(".json", ".txt")
            os.startfile(txt if os.path.exists(txt) else self.last_cert_path)

    def verify_cert(self):
        p = filedialog.askopenfilename(title="Select certificate .json", filetypes=[("Certificate", "*.json")])
        if p:
            res = verify_certificate(p)
            allok = all(ok for ok, _ in res)
            (messagebox.showinfo if allok else messagebox.showerror)(
                "Certificate verification", ("AUTHENTIC / UNMODIFIED\n\n" if allok else "TAMPERED OR INVALID\n\n")
                + "\n".join(("[OK] " if ok else "[!!] ") + m for ok, m in res))
