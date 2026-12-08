"""STEP 7 - Sanitization engine (the only module that destroys data).

Overwrite: diskpart clean (Windows) / unmount (Linux) + zero-fill of a chosen region.
Hardware methods (Linux): ATA Secure Erase, ATA Sanitize, NVMe Sanitize, NVMe Format NVM -> hw_erase.py
"""
import os
import subprocess
import tempfile
import time

from . import hw_erase
from .config import CHUNK


def diskpart_clean(disk_number):
    """Remove the partition table so Windows releases the volumes (needed for raw writes)."""
    fd, path = tempfile.mkstemp(suffix=".txt")
    with os.fdopen(fd, "w") as f:
        f.write(f"select disk {disk_number}\nclean\n")
    try:
        r = subprocess.run(["diskpart", "/s", path], capture_output=True, text=True)
    finally:
        os.remove(path)
    time.sleep(2)
    out = (r.stdout or "") + (r.stderr or "")
    return "succeeded" in out.lower(), out


def _write_all(f, buf):
    mv = memoryview(buf)
    while len(mv):
        mv = mv[f.write(mv):]


def write_pattern(path, nbytes, block, progress_cb):
    """Write `block` repeatedly over the first nbytes of path. progress_cb(percent)."""
    with open(path, "r+b", buffering=0) as f:
        done = 0
        while done < nbytes:
            n = min(CHUNK, nbytes - done)
            _write_all(f, block[:n])
            done += n
            progress_cb(done * 100 // nbytes)
        try:
            os.fsync(f.fileno())
        except OSError:
            pass


def write_zeros(path, nbytes, progress_cb):
    """Zero-fill the first nbytes of path."""
    write_pattern(path, nbytes, bytes(CHUNK), progress_cb)


def execute_method(method, drive, nbytes, emit, backend, sleep=time.sleep):
    """Run the chosen method. Returns {'commands': [...], 'output': '...'}; raises on failure."""
    if method["kind"] == "overwrite":
        write_zeros(drive["path"], nbytes, lambda p: emit("progress", "Overwriting with zeros", p))
        return {"commands": hw_erase.plan_commands(method, drive, nbytes), "output": ""}
    return hw_erase.execute_hardware(method, drive, backend.run, emit, sleep)
