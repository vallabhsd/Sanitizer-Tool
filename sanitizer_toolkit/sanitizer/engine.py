"""STEP 6 - Sanitization engine (the only module that destroys data).

IMPLEMENTED: diskpart clean (remove partition table) + zero-fill overwrite.
NOT EXECUTED (planned): ATA Secure Erase / Sanitize, NVMe Sanitize / Format NVM, crypto erase.
"""
import os
import subprocess
import tempfile
import time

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
