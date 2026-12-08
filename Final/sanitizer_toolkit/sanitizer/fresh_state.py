"""STEP 8b - "Brand-new device" check.

A new drive contains only its filesystem structures and the few entries Windows adds by itself
(System Volume Information, $RECYCLE.BIN) - and NO user data. After the fresh volume is created
this module lists the volume root and confirms nothing else is there.
"""
import os

from .config import ALLOWED_SYSTEM_ENTRIES


def inspect_volume(root, listdir=os.listdir):
    """Return a dict describing what is visible in the volume root."""
    try:
        entries = sorted(listdir(root))
    except OSError as e:
        return {"readable": False, "error": str(e), "entries": [], "unexpected_entries": [],
                "factory_fresh": False}
    unexpected = [e for e in entries if e.lower() not in ALLOWED_SYSTEM_ENTRIES]
    return {"readable": True, "entries": entries, "unexpected_entries": unexpected,
            "factory_fresh": not unexpected}


def describe(state):
    if not state["readable"]:
        return "Could not read the new volume: " + state["error"]
    if state.get("blank_drive"):
        if state["factory_fresh"]:
            return "Brand-new state confirmed: no partitions, no filesystem or partition-table signature"
        return "Drive is not blank: " + ", ".join(state["unexpected_entries"])
    if state["factory_fresh"]:
        shown = ", ".join(state["entries"]) or "nothing"
        return f"Brand-new state confirmed: only essential system entries present ({shown})"
    return "Unexpected entries found on new volume: " + ", ".join(state["unexpected_entries"])


def inspect_blank_drive(path, run):
    """Brand-new state for a drive that was left UNPARTITIONED (hardware-erased internal drives):
    no partitions and no filesystem / partition-table signature."""
    rc, out = run(["lsblk", "-nr", "-o", "NAME,TYPE", path])
    parts = [ln.split()[0] for ln in out.splitlines() if len(ln.split()) > 1 and ln.split()[1] == "part"]
    rc2, sig = run(["blkid", "-p", path])           # exit status 2 + no output = nothing found
    signatures = [] if (rc2 == 2 or not sig.strip()) else [sig.strip()[:120]]
    unexpected = parts + signatures
    return {"readable": True, "entries": [], "unexpected_entries": unexpected,
            "factory_fresh": not unexpected, "blank_drive": True}
