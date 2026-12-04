"""STEP 7 - Verification: read the region back and count non-zero bytes."""
import hashlib

from .config import CHUNK


def readback(path, nbytes, progress_cb=lambda p: None):
    """Read the first nbytes. Returns counts, the first 32 bytes, and a SHA-256 of everything read."""
    bad, done, h, sample = 0, 0, hashlib.sha256(), b""
    with open(path, "rb", buffering=0) as f:
        while done < nbytes:
            b = f.read(min(CHUNK, nbytes - done))
            if not b:
                break
            sample = sample or b[:32]
            bad += len(b) - b.count(0)
            h.update(b)
            done += len(b)
            progress_cb(done * 100 // nbytes)
    return {"bytes_checked": done, "nonzero_bytes": bad,
            "all_zero": bad == 0 and done == nbytes,
            "first_32_bytes_hex": sample.hex(), "region_sha256": h.hexdigest()}
