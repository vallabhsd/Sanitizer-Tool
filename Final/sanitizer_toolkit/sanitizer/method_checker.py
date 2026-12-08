"""STEP 4 - Method checking: which sanitization methods can run on THIS drive, right now?

Row status values:
    AVAILABLE      the drive reports support and nothing blocks it - can be run now
    BLOCKED        supported, but something must be fixed first (frozen drive, password set,
                   tool not installed ...) - the reason says what
    LINUX ONLY     supported by this kind of drive, but hardware commands need the Linux edition
    NOT SUPPORTED  the drive does not offer it
"""
from . import config as C
from .safety import safety_check

# Each method: id, name, nist level, kind (how it is executed), family (which drives list it),
# cap (capability flag that must be true), and execution parameters.
METHODS = [
    dict(id="nvme_sanitize_block", name="NVMe Sanitize - Block Erase", nist="Purge", kind="nvme_sanitize",
         group="nvme", cap="sanitize_block", action=2),
    dict(id="nvme_sanitize_crypto", name="NVMe Sanitize - Crypto Erase", nist="Purge", kind="nvme_sanitize",
         group="nvme", cap="sanitize_crypto", action=4),
    dict(id="nvme_format_user", name="NVMe Format NVM - User Data Erase", nist="Purge", kind="nvme_format",
         group="nvme", cap="format_supported", ses=1),
    dict(id="nvme_format_crypto", name="NVMe Format NVM - Crypto Erase", nist="Purge", kind="nvme_format",
         group="nvme", cap="format_crypto", ses=2),
    dict(id="ata_sanitize_block", name="ATA Sanitize - Block Erase", nist="Purge", kind="ata_sanitize",
         group="ata", cap="sanitize_block", mode="block"),
    dict(id="ata_sanitize_crypto", name="ATA Sanitize - Crypto Scramble", nist="Purge", kind="ata_sanitize",
         group="ata", cap="sanitize_crypto", mode="crypto"),
    dict(id="ata_sanitize_overwrite", name="ATA Sanitize - Overwrite", nist="Purge", kind="ata_sanitize",
         group="ata", cap="sanitize_overwrite", mode="overwrite"),
    dict(id="ata_enhanced_erase", name="ATA Enhanced Secure Erase", nist="Purge", kind="ata_secure",
         group="ata", cap="enhanced_erase_supported", enhanced=True),
    dict(id="ata_secure_erase", name="ATA Secure Erase", nist="Purge", kind="ata_secure",
         group="ata", cap="security_supported", enhanced=False),
    dict(id="overwrite_zero", name="Overwrite with zeros (full or partial)", nist="Clear", kind="overwrite",
         group="any", cap=None),
]

# Preference order when choosing the recommended method (first AVAILABLE wins).
PRIORITY = ["nvme_sanitize_block", "nvme_sanitize_crypto", "nvme_format_user", "nvme_format_crypto",
            "ata_sanitize_block", "ata_sanitize_crypto", "ata_enhanced_erase", "ata_secure_erase",
            "ata_sanitize_overwrite", "overwrite_zero"]


def _group_for(d):
    return {"nvme": "nvme", "ata": "ata", "usb": "ata"}.get(d["family"])


def _row(m, status, reason):
    r = dict(m)
    r.update(status=status, reason=reason, full_only=(m["kind"] != "overwrite"))
    return r


def methods_for(d, caps=None):
    """Return the list of method rows (dicts) relevant to this drive."""
    caps = caps or {}
    g = _group_for(d)
    rows = []
    for m in METHODS:
        if m["group"] == "any":
            rows.append(_row(m, "AVAILABLE", "Implemented in this tool - works on any drive (best-effort on flash)"))
            continue
        if m["group"] != g:
            continue
        if d["platform"] == "windows":
            if d["family"] == "usb":
                rows.append(_row(m, "NOT SUPPORTED", "USB bridges normally block this command - probe from the Linux edition"))
            else:
                rows.append(_row(m, "LINUX ONLY", "Run this tool from a Linux Live USB (hdparm / nvme-cli)"))
            continue
        rows.append(_linux_row(m, d, caps))
    return rows


def _linux_row(m, d, caps):
    tool = "nvme" if m["group"] == "nvme" else "hdparm"
    if not caps.get("tools", {}).get(tool):
        return _row(m, "BLOCKED", f"{'nvme-cli' if tool == 'nvme' else 'hdparm'} is not installed")
    info = caps.get("nvme" if m["group"] == "nvme" else "ata")
    if not info or not info.get("present"):
        why = ("Drive did not answer NVMe identify" if m["group"] == "nvme"
               else "No ATA identify data (USB bridge or not an ATA drive)")
        return _row(m, "NOT SUPPORTED", why)
    if not info.get(m["cap"]):
        return _row(m, "NOT SUPPORTED", "Drive does not report support for this command")
    if m["kind"] == "ata_secure":
        if info["security_frozen"]:
            return _row(m, "BLOCKED", "Drive is FROZEN by the BIOS - suspend/wake the PC or hot-plug the drive, then Rescan")
        if info["security_locked"] or info["security_enabled"]:
            return _row(m, "BLOCKED", "ATA security already enabled/locked - disable it first (needs the existing password)")
        mins = info["enhanced_erase_minutes" if m["enhanced"] else "secure_erase_minutes"]
        return _row(m, "AVAILABLE", f"Drive estimate: {mins} min" if mins else "Supported")
    if m["kind"] == "ata_sanitize":
        return _row(m, "AVAILABLE", "Supported (runs inside the drive)")
    if m["kind"] == "nvme_sanitize":
        return _row(m, "AVAILABLE", "Supported (runs inside the drive)")
    return _row(m, "AVAILABLE", "Supported")


def recommended(rows):
    """Return the best AVAILABLE row (hardware Purge methods first, overwrite last) or None."""
    avail = {r["id"]: r for r in rows if r["status"] == "AVAILABLE"}
    for mid in PRIORITY:
        if mid in avail:
            return avail[mid]
    return None


def job_feasibility(d, rows=None):
    """Return (can_be_done, message) for the banner in the window."""
    ok, why = safety_check(d)
    if not ok:
        return False, f"JOB CANNOT BE DONE: {why}"
    rec = recommended(rows) if rows is not None else None
    if rows is not None and rec is None:
        return False, "JOB CANNOT BE DONE: no method is currently available (see the Reason column)"
    if rec is None:
        return True, "JOB CAN BE DONE"
    level = "Purge-level hardware method" if rec["kind"] != "overwrite" else "best-effort overwrite (Clear level)"
    return True, f"JOB CAN BE DONE - recommended: {rec['name']}  ({level})"
