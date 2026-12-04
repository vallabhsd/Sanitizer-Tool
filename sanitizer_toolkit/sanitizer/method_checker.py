"""STEP 3 - Method checking: which sanitization methods are possible for this drive?

Status values:
    AVAILABLE        this tool can perform it now
    PLANNED          the drive type supports it, but this MVP does not execute it
                     (needs a Linux Live USB with hdparm / nvme-cli)
    NOT SUPPORTED    the drive type cannot do it
"""
from .safety import safety_check


def methods_for(d):
    """Return a list of (method, NIST level, status, reason)."""
    t = d["type"]
    ata = t in ("HDD", "SATA SSD", "SATA/ATA drive")
    nvme = t == "NVMe SSD"
    flash = t.startswith("USB") or t.startswith("Virtual")
    why_not = "USB flash/bridge/virtual disk does not expose this command" if flash else "Wrong drive type"

    def row(name, supported, reason):
        return (name, "Purge", "PLANNED (not run by MVP)" if supported else "NOT SUPPORTED",
                reason if supported else why_not)

    return [
        row("ATA Secure Erase", ata, "Run from Linux Live USB with hdparm"),
        row("ATA Sanitize", ata, "Run from Linux Live USB with hdparm"),
        row("NVMe Sanitize", nvme, "Run from Linux Live USB with nvme-cli"),
        row("NVMe Format NVM (secure erase)", nvme, "Run from Linux Live USB with nvme-cli"),
        row("Cryptographic Erase (SED)", ata or nvme, "Only if drive is self-encrypting"),
        ("Full-drive overwrite (zero-fill)", "Clear" + (" (best-effort on flash)" if flash else ""),
         "AVAILABLE", "Implemented in this tool"),
        ("Partial overwrite (demo region)", "Clear (partial - demo only)", "AVAILABLE",
         "Implemented in this tool"),
    ]


def job_feasibility(d):
    """Return (can_be_done: bool, message) for the banner in the GUI."""
    ok, why = safety_check(d)
    if not ok:
        return False, f"JOB CANNOT BE DONE: {why}"
    return True, ("JOB CAN BE DONE: best-effort overwrite (Clear level). "
                  "Secure-erase commands are not supported on this drive.")
