"""Orchestrates one sanitization job (steps 4 -> 8). Contains NO window code.

Everything that touches Windows (scan, clean, create volume) is injectable, so the whole
flow can be unit-tested on any computer using an ordinary file as a fake disk.
"""
import os
import time
import uuid
from datetime import datetime

from . import config as C
from .certificate import build_certificate, finalize, save_bundle
from .engine import diskpart_clean, write_zeros
from .event_log import EventLog
from .fresh_state import describe, inspect_volume
from .identification import scan_drives
from .logger import get_logger
from .safety import safety_check, same_identity, validate_device_path
from .utils import human
from .verification import readback
from .volume_setup import create_volume, volume_root

log = get_logger()


class Abort(Exception):
    """Raised after an error was already logged; carries the flowchart step that failed."""
    def __init__(self, step):
        self.step = step


class Job:
    def __init__(self, drive, nbytes, full, operator, emit, *, scan=scan_drives, creator=create_volume,
                 cleaner=diskpart_clean, root_of=volume_root, strict_path=True, cert_dir=None):
        self.d, self.nbytes, self.full, self.operator, self.emit = drive, nbytes, full, operator, emit
        self.scan, self.creator, self.cleaner, self.root_of = scan, creator, cleaner, root_of
        self.strict_path, self.cert_dir = strict_path, cert_dir or C.CERT_DIR
        self.events = EventLog()
        self.warnings, self.errors = [], []

    # ---- logging helpers
    def note(self, step, status, detail):
        self.events.add(step, status, detail)
        self.emit("log", f"[{status}] {step}: {detail}")
        log.info("%s | %s | %s", step, status, detail)

    def fail(self, step, detail):
        self.errors.append(f"{step}: {detail}")
        self.note(step, "ERROR", detail)

    # ---- main flow
    def run(self):
        d, emit = self.d, self.emit
        before = after = None
        secs, letter, result, storage = 0.0, None, "FAILED", None
        self.note("Start", "INFO", f"Job started for {d['path']} model={d['model']} serial={d['serial']} "
                                    f"size={d['size']} region={self.nbytes} bytes")
        try:
            # ---- STEP 4: re-validate immediately before anything destructive
            emit("step", C.STEP_SAFETY, "run")
            if self.strict_path and not validate_device_path(d["path"]):
                self.fail("Safety re-check", f"Refusing to write to non-physical-drive path {d['path']}")
                raise Abort(C.STEP_SAFETY)
            cur = next((x for x in self.scan() if x["number"] == d["number"]), None)
            ok, why = safety_check(cur) if cur else (False, "disk vanished")
            if not (cur and same_identity(d, cur) and ok):
                reason = why if not ok else ("disk identity changed (model/serial/size differ) - "
                                             "disk numbers may have shifted")
                self.fail("Safety re-check", "Aborted before any write: " + reason)
                raise Abort(C.STEP_SAFETY)
            self.note("Safety re-check", "OK", "Disk identity unchanged; system protection rules still pass")
            emit("step", C.STEP_SAFETY, "ok")

            # ---- STEP 6: sanitize
            emit("step", C.STEP_SANITIZE, "run")
            sample_n = min(self.nbytes, C.PRE_SAMPLE_BYTES)
            before = readback(d["path"], sample_n,
                              lambda p: emit("progress", "Sampling existing data (before)", p))
            self.note("Pre-wipe sample", "OK", f"Read first {human(sample_n)}: "
                                               f"{before['nonzero_bytes']:,} non-zero bytes present")
            okc, out = self.cleaner(d["number"])
            if not okc:
                self.fail("Partition removal", "diskpart clean failed: " + out.strip()[-200:])
                raise Abort(C.STEP_SANITIZE)
            self.note("Partition removal", "OK", "diskpart clean succeeded (partition table removed)")
            t0 = time.time()
            write_zeros(d["path"], self.nbytes, lambda p: emit("progress", "Overwriting with zeros", p))
            secs = time.time() - t0
            self.note("Overwrite", "OK", f"{human(self.nbytes)} zero-filled in {secs:.1f}s "
                                         f"({human(self.nbytes / max(secs, 0.001))}/s)")
            emit("step", C.STEP_SANITIZE, "ok")

            # ---- STEP 7: verify
            emit("step", C.STEP_VERIFY, "run")
            after = readback(d["path"], self.nbytes, lambda p: emit("progress", "Read-back AFTER wipe", p))
            if after["all_zero"]:
                self.note("Post-wipe read-back", "OK", f"{after['bytes_checked']:,} bytes checked, all zero")
                result = "PASS (Clear-level, best-effort)"
                emit("step", C.STEP_VERIFY, "ok")
            else:
                self.fail("Post-wipe read-back", f"{after['nonzero_bytes']:,} non-zero bytes remain")
                result = "FAILED - data remains"
                emit("step", C.STEP_VERIFY, "fail")
        except PermissionError as e:
            self.fail("Access", f"Access denied: {e}. Close Explorer windows on the USB, replug, retry.")
            emit("step", C.STEP_SANITIZE, "fail")
        except Abort as e:
            emit("step", e.step, "fail")
        except Exception as e:  # noqa
            self.fail("Unexpected", str(e))
            emit("step", C.STEP_SANITIZE, "fail")

        # ---- warnings (always honest about limits)
        if not self.full:
            self.warnings.append(f"PARTIAL: only the first {human(self.nbytes)} of {human(d['size'])} "
                                 f"were overwritten (demo).")
        if not d["type"].startswith("HDD"):
            self.warnings.append("Overwrite on flash/SSD/virtual media is NOT Purge-level (NIST SP 800-88); "
                                 "wear-levelled hidden blocks cannot be reached.")
        self.warnings.append("ATA/NVMe secure-erase and cryptographic erase were not available/executed.")
        self.warnings.append("Read-back passes through the OS and may be cached.")

        # ---- STEP 8: fresh volume + brand-new-state check + certificate
        emit("step", C.STEP_CERT, "run")
        try:
            if before is None:
                self.note("Certificate storage", "SKIP",
                          "Sanitization did not run; failure record saved locally only")
            else:
                letter = self.creator(d["number"])
                root = self.root_of(letter)
                self.note("Volume setup", "OK", f"New {C.FILESYSTEM} volume created as {letter}:")
                state = inspect_volume(root)
                self.note("Brand-new state check", "OK" if state["factory_fresh"] else "WARN", describe(state))
                if not state["factory_fresh"]:
                    self.warnings.append("New volume is not empty: " + describe(state))
                storage = {"drive_letter": letter + ":", "filesystem": C.FILESYSTEM, "label": C.VOLUME_LABEL,
                           "entries_before_certificate": state["entries"],
                           "unexpected_entries": state["unexpected_entries"],
                           "factory_fresh": state["factory_fresh"],
                           "note": "A fresh filesystem was created AFTER verification so the drive opens like "
                                   "a new device and can hold this certificate; its metadata overwrote a few "
                                   "wiped sectors."}
        except Exception as e:  # noqa
            letter = None
            self.fail("Certificate storage", str(e))
            if result.startswith("PASS"):
                result += " - certificate NOT saved to USB"

        cert_id = "SC-" + datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6].upper()
        self.note("Certificate", "INFO", f"Issuing certificate {cert_id}")
        cert = build_certificate(cert_id=cert_id, operator=self.operator, drive=d, nbytes=self.nbytes,
                                 full=self.full, seconds=secs, before=before, after=after, result=result,
                                 warnings=self.warnings, errors=self.errors, storage=storage,
                                 events=self.events.events, chain_head=self.events.head)
        body, digest, text = finalize(cert)

        paths = {}
        os.makedirs(self.cert_dir, exist_ok=True)
        targets = [("local", self.cert_dir, cert_id)]
        if letter:
            targets.insert(0, ("usb", self.root_of(letter), C.CERT_BASENAME))
        for label, folder, base in targets:
            try:
                paths[label] = save_bundle(folder, base, body, text, digest)
            except Exception as e:  # noqa
                self.errors.append(f"Saving certificate to {label}: {e}")
        emit("step", C.STEP_CERT, "ok" if "usb" in paths else "fail" if letter is None else "warn")
        emit("done", {"result": result, "paths": paths, "hash": digest, "cert": cert})
        log.info("Job finished: %s", result)
        return cert
