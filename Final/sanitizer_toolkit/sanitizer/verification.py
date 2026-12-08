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


# ============================================================================================
# Sampled verification - used after HARDWARE erases (secure erase / sanitize / format).
# After these, a drive may read back zeros, 0xFF, or random-looking data (crypto erase), so
# "all zero" is the wrong test. Instead: fingerprint many blocks BEFORE, fingerprint the same
# blocks AFTER, and require that no block that held real data is still identical.
# ============================================================================================
import random

from .config import SAMPLE_BLOCK_SIZE, SAMPLE_BLOCKS


def sample_offsets(size, count=SAMPLE_BLOCKS, block=SAMPLE_BLOCK_SIZE):
    """Deterministic block offsets: first block, last block, and spread-out + pseudo-random ones."""
    block = min(block, size - size % 4096) or 4096
    last = max(0, (size - block) // 4096 * 4096)
    rnd = random.Random(size)                       # same drive size -> same offsets before and after
    offs = {0, last}
    n = max(0, count - 2)
    for i in range(n // 2):                         # evenly spread
        offs.add(((size - block) * (i + 1) // (n // 2 + 1)) // 4096 * 4096)
    while len(offs) < count and len(offs) < max(1, last // 4096 + 1):
        offs.add(rnd.randrange(0, max(1, last // 4096 + 1)) * 4096)
    return sorted(offs), block


def fingerprint_samples(path, size, progress_cb=lambda p: None, count=SAMPLE_BLOCKS,
                        block=SAMPLE_BLOCK_SIZE, offsets=None):
    """Read each sample block and record its SHA-256 and whether it is one repeated byte."""
    if offsets is None:
        offsets, block = sample_offsets(size, count, block)
    out = []
    with open(path, "rb", buffering=0) as f:
        for i, off in enumerate(offsets):
            f.seek(off)
            data = f.read(block)
            uniform = data[0] if data and data.count(data[0]) == len(data) else None
            out.append({"offset": off, "length": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                        "uniform_byte": uniform})
            progress_cb((i + 1) * 100 // len(offsets))
    return out


def compare_samples(before, path, progress_cb=lambda p: None):
    """Re-read the same blocks and decide: PASS / FAIL / INCONCLUSIVE."""
    offs = [b["offset"] for b in before]
    block = before[0]["length"] if before else SAMPLE_BLOCK_SIZE
    after = fingerprint_samples(path, 0, progress_cb, block=block, offsets=offs)
    informative = [(b, a) for b, a in zip(before, after) if b["uniform_byte"] is None]
    survived = [b["offset"] for b, a in informative if b["sha256"] == a["sha256"]]
    after_zero = sum(1 for a in after if a["uniform_byte"] == 0)
    after_ff = sum(1 for a in after if a["uniform_byte"] == 0xFF)
    if survived:
        verdict = "FAIL"
    elif not informative:
        verdict = "INCONCLUSIVE"
    else:
        verdict = "PASS"
    return {"samples": len(before), "informative_blocks": len(informative),
            "survived_blocks": len(survived), "survived_offsets": survived[:10],
            "after_blocks_all_zero": after_zero, "after_blocks_all_ff": after_ff,
            "verdict": verdict, "after_samples": after}
