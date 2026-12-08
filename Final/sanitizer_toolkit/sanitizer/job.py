"""Orchestrates one sanitization job (steps 5 -> 9). Contains NO window code and NO platform code:
everything operating-system specific comes from the `backend` (see backends.py).

Flow:  safety re-check -> look at existing data -> prepare drive -> run the chosen method ->
       verify -> (fresh volume | blank check) -> certificate.
With dry_run=True the safety checks, planning and certificate still happen, but nothing is modified.
"""
import os
import time
import uuid
from datetime import datetime

from . import config as C
from .backends import get_backend
from .certificate import build_certificate, finalize, save_bundle
from .engine import execute_method
from .event_log import EventLog
from .fresh_state import describe, inspect_volume
from .hw_erase import EraseError, plan_commands
from .logger import get_logger
from .safety import safety_check, same_identity, validate_device_path
from .utils import human
from .verification import compare_samples, fingerprint_samples, readback, sample_offsets

log = get_logger()


class Abort(Exception):
    """Raised after an error was already logged; carries the flowchart step that failed."""
    def __init__(self, step):
        self.step = step


class Job:
    def __init__(self, drive, method, nbytes, full, operator, emit, *, backend=None, strict_path=True,
                 cert_dir=None, extra_cert_dir=None, dry_run=False, executor=execute_method,
                 sleep=time.sleep):
        self.d, self.m, self.nbytes, self.full, self.operator, self.emit = drive, method, nbytes, full, operator, emit
        self.be = backend or get_backend()
        self.strict_path, self.cert_dir, self.extra_cert_dir = strict_path, cert_dir or C.CERT_DIR, extra_cert_dir
        self.dry_run, self.executor, self.sleep = dry_run, executor, sleep
        self.events = EventLog()
        self.warnings, self.errors = [], []
        self.commands, self.output = [], ""

    # ---- logging helpers
    def note(self, step, status, detail):
        self.events.add(step, status, detail)
        self.emit("log", f"[{status}] {step}: {detail}")
        log.info("%s | %s | %s", step, status, detail)

    def fail(self, step, detail):
        self.errors.append(f"{step}: {detail}")
        self.note(step, "ERROR", detail)

    # ---- safety re-check (immediately before anything destructive)
    def _recheck(self):
        d, emit = self.d, self.emit
        emit("step", C.STEP_SAFETY, "run")
        if self.strict_path and not validate_device_path(d["path"]):
            self.fail("Safety re-check", f"Refusing to write to non-physical-drive path {d['path']}")
            raise Abort(C.STEP_SAFETY)
        cur = next((x for x in self.be.scan() if x["id"] == d["id"]), None)
        ok, why = safety_check(cur) if cur else (False, "disk vanished")
        if not (cur and same_identity(d, cur) and ok):
            reason = why if not ok else ("disk identity changed (model/serial/size differ) - "
                                         "device names/numbers may have shifted")
            self.fail("Safety re-check", "Aborted before any write: " + reason)
            raise Abort(C.STEP_SAFETY)
        self.note("Safety re-check", "OK", "Disk identity unchanged; system protection rules still pass")
        emit("step", C.STEP_SAFETY, "ok")
        return cur

    # ---- the destructive part + verification
    def _execute(self, cur):
        d, m, emit, be = self.d, self.m, self.emit, self.be
        overwrite = m["kind"] == "overwrite"
        emit("step", C.STEP_SANITIZE, "run")

        # 1. look at the existing data (so the certificate can prove it changed)
        if overwrite:
            n = min(self.nbytes, C.PRE_SAMPLE_BYTES)
            before = readback(d["path"], n, lambda p: emit("progress", "Sampling existing data (before)", p))
            self.note("Pre-wipe sample", "OK", f"Read first {human(n)}: {before['nonzero_bytes']:,} non-zero bytes present")
        else:
            before = fingerprint_samples(d["path"], d["size"],
                                         lambda p: emit("progress", "Fingerprinting sample blocks (before)", p))
            info = sum(1 for b in before if b["uniform_byte"] is None)
            self.note("Pre-erase sampling", "OK", f"{len(before)} blocks fingerprinted; {info} contain data")

        # 2. prepare (Windows: diskpart clean | Linux: unmount)
        ok, out = be.prepare(cur)
        if not ok:
            self.fail("Prepare drive", out.strip()[-200:])
            raise Abort(C.STEP_SANITIZE)
        self.note("Prepare drive", "OK", out.strip()[-150:] or "ready")

        # 3. run the method
        t0 = time.time()
        res = self.executor(m, d, self.nbytes, emit, be, self.sleep)
        secs = time.time() - t0
        self.commands, self.output = res.get("commands", []), res.get("output", "")
        self.note("Sanitize", "OK", f"{m['name']} finished in {secs:.1f}s")
        be.refresh(d)
        emit("step", C.STEP_SANITIZE, "ok")

        # 4. verify
        emit("step", C.STEP_VERIFY, "run")
        if overwrite:
            after = readback(d["path"], self.nbytes, lambda p: emit("progress", "Read-back AFTER wipe", p))
            verdict = "PASS" if after["all_zero"] else "FAIL"
            verification = {"mode": "full zero read-back", "before": before, "after": after, "verdict": verdict}
            if verdict == "PASS":
                self.note("Verification", "OK", f"{after['bytes_checked']:,} bytes read back, all zero")
                result = "PASS (Clear-level, best-effort)"
            else:
                self.fail("Verification", f"{after['nonzero_bytes']:,} non-zero bytes remain")
                result = "FAILED - data remains"
        else:
            cmp = compare_samples(before, d["path"], lambda p: emit("progress", "Re-reading sample blocks", p))
            verdict = cmp["verdict"]
            verification = {"mode": "sampled comparison", "verdict": verdict, "summary": {
                k: v for k, v in cmp.items() if k != "after_samples"},
                "before_samples": [{"offset": b["offset"], "sha256": b["sha256"][:16]} for b in before],
                "after_samples": [{"offset": a["offset"], "sha256": a["sha256"][:16]} for a in cmp["after_samples"]],
                "note": "Sampled verification (not every byte). Relies on the drive firmware implementing the command correctly."}
            if verdict == "PASS":
                self.note("Verification", "OK", f"None of {cmp['informative_blocks']} sampled data blocks survived")
                result = f"PASS ({m['nist']}-level method executed, sampled verification)"
            elif verdict == "INCONCLUSIVE":
                self.note("Verification", "WARN", "Sampled blocks held no data before the erase - cannot prove a change")
                result = "COMPLETED - verification inconclusive (sampled areas were already empty)"
            else:
                self.fail("Verification", f"{cmp['survived_blocks']} sampled data blocks are unchanged")
                result = "FAILED - data survived in sampled blocks"
        emit("step", C.STEP_VERIFY, "ok" if result.startswith(("PASS", "COMPLETED")) else "fail")
        return result, verification, secs

    def run(self):
        d, m, emit, be = self.d, self.m, self.emit, self.be
        result, verification, secs, storage, loc = "FAILED", None, 0.0, None, None
        self.note("Start", "INFO", f"Job started: {m['name']} on {d['path']} model={d['model']} "
                                    f"serial={d['serial']} size={d['size']} region={self.nbytes} bytes"
                                    + (" [DRY RUN]" if self.dry_run else ""))
        try:
            cur = self._recheck()
            if self.dry_run:
                self.commands = plan_commands(m, d, self.nbytes)
                self.note("Dry run", "INFO", "Nothing will be modified. Commands that WOULD run: " + " ; ".join(self.commands))
                result = "DRY RUN - nothing was modified"
                verification = {"mode": "none", "verdict": "SKIPPED", "note": "Dry run - no data was changed, so nothing to verify."}
                for s in (C.STEP_SANITIZE, C.STEP_VERIFY):
                    emit("step", s, "warn")
            else:
                result, verification, secs = self._execute(cur)
        except PermissionError as e:
            self.fail("Access", f"Access denied: {e}. Close programs using the drive, replug it, retry.")
            emit("step", C.STEP_SANITIZE, "fail")
        except Abort as e:
            emit("step", e.step, "fail")
        except EraseError as e:
            self.fail("Sanitize", str(e))
            emit("step", C.STEP_SANITIZE, "fail")
        except Exception as e:  # noqa
            self.fail("Unexpected", str(e))
            emit("step", C.STEP_SANITIZE, "fail")

        # ---- honest warnings
        if self.dry_run:
            self.warnings.append("DRY RUN: no data was changed on the drive.")
        if m["kind"] == "overwrite":
            if not self.full:
                self.warnings.append(f"PARTIAL: only the first {human(self.nbytes)} of {human(d['size'])} were overwritten (demo).")
            if not d["type"].startswith("HDD"):
                self.warnings.append("Overwrite on flash/SSD/virtual media is NOT Purge-level (NIST SP 800-88); "
                                     "wear-levelled hidden blocks cannot be reached.")
            self.warnings.append("Read-back passes through the OS and may be cached.")
        else:
            self.warnings.append("Hardware erase relies on the drive firmware; verification is sampled, not every byte.")
            if "crypto" in m["id"]:
                self.warnings.append("Crypto erase destroys the encryption key; it is only as strong as the drive's encryption.")

        # ---- certificate storage + brand-new-state check
        emit("step", C.STEP_CERT, "run")
        try:
            if verification is None or self.dry_run or not result.split()[0] in ("PASS", "COMPLETED"):
                self.note("Drive state", "SKIP", "Not changing the drive after a dry run / failed run")
            elif be.create_volume and d["removable"]:
                loc = be.create_volume(d)
                root = be.root_of(loc)
                self.note("Volume setup", "OK", f"New {C.FILESYSTEM} volume created at {loc}")
                state = inspect_volume(root)
                self.note("Brand-new state check", "OK" if state["factory_fresh"] else "WARN", describe(state))
                if not state["factory_fresh"]:
                    self.warnings.append("New volume is not empty: " + describe(state))
                storage = {"location": loc, "filesystem": C.FILESYSTEM, "label": C.VOLUME_LABEL,
                           "entries_before_certificate": state["entries"],
                           "unexpected_entries": state["unexpected_entries"],
                           "factory_fresh": state["factory_fresh"],
                           "note": "A fresh filesystem was created AFTER verification so the drive opens like a new "
                                   "device and can hold this certificate; its metadata overwrote a few sectors."}
            elif be.blank_check:
                state = be.blank_check(d)
                self.note("Brand-new state check", "OK" if state["factory_fresh"] else "WARN", describe(state))
                storage = {"location": None, "filesystem": None, "label": None, "entries_before_certificate": [],
                           "unexpected_entries": state["unexpected_entries"], "factory_fresh": state["factory_fresh"],
                           "note": "Drive left blank (no partition table or filesystem) like a new unformatted drive; "
                                   "the certificate is stored on the host, not on this drive."}
        except Exception as e:  # noqa
            loc = None
            self.fail("Drive state / certificate storage", str(e))
            if result.startswith("PASS"):
                result += " - certificate NOT saved on the drive"

        cert_id = "SC-" + datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6].upper()
        self.note("Certificate", "INFO", f"Issuing certificate {cert_id}")
        cert = build_certificate(cert_id=cert_id, operator=self.operator, drive=d, method=m, nbytes=self.nbytes,
                                 full=self.full, seconds=secs, verification=verification, result=result,
                                 warnings=self.warnings, errors=self.errors, storage=storage,
                                 events=self.events.events, chain_head=self.events.head,
                                 dry_run=self.dry_run, commands=self.commands, output=self.output)
        body, digest, text = finalize(cert)

        paths = {}
        targets = [("local", self.cert_dir, cert_id)]
        if loc:
            targets.insert(0, ("drive", be.root_of(loc), C.CERT_BASENAME))
        if self.extra_cert_dir:
            targets.append(("extra", self.extra_cert_dir, cert_id))
        for label, folder, base in targets:
            try:
                os.makedirs(folder, exist_ok=True)
                paths[label] = save_bundle(folder, base, body, text, digest)
            except Exception as e:  # noqa
                self.errors.append(f"Saving certificate to {label}: {e}")
        if loc:
            be.close_volume(loc)
        emit("step", C.STEP_CERT, "ok" if ("drive" in paths or (not loc and "local" in paths and storage is not None)
                                           or self.dry_run) else "warn" if "local" in paths else "fail")
        emit("done", {"result": result, "paths": paths, "hash": digest, "cert": cert})
        log.info("Job finished: %s", result)
        return cert
