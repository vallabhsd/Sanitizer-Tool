"""STEP 2 - Drive identification.

Turns the raw PowerShell record into a clean drive dict and decides the drive TYPE
(USB flash, NVMe SSD, SATA SSD, HDD, virtual disk ...).
"""
from .drive_detection import detect_raw_disks


def classify(bus, media):
    bus, media = (bus or "").lower(), (media or "").lower()
    if "virtual" in bus:
        return "Virtual disk (VHD)"
    if bus == "nvme":
        return "NVMe SSD"
    if bus == "usb":
        return "USB flash drive / storage"
    if bus in ("sata", "ata", "sas", "raid", "scsi"):
        return "HDD" if media == "hdd" else "SATA SSD" if media == "ssd" else "SATA/ATA drive"
    return f"Other ({bus or 'unknown'})"


def identify(raw):
    """raw PowerShell record -> normalized drive dict used by every other module."""
    letters = raw.get("Letters") or []
    letters = [letters] if isinstance(letters, str) else letters
    n = int(raw["Number"])
    return {
        "number": n,
        "path": rf"\\.\PhysicalDrive{n}",
        "model": (raw.get("Model") or "").strip(),
        "serial": (raw.get("Serial") or "").strip(),
        "size": int(raw.get("Size") or 0),
        "bus": raw.get("Bus") or "",
        "style": raw.get("Style") or "",
        "sector": int(raw.get("Sector") or 512),
        "is_system": bool(raw.get("IsSystem")),
        "is_boot": bool(raw.get("IsBoot")),
        "readonly": bool(raw.get("ReadOnly")),
        "letters": [x.upper() for x in letters],
        "type": classify(raw.get("Bus"), raw.get("Media")),
    }


def identify_all(raw_disks):
    return [identify(r) for r in raw_disks]


def scan_drives():
    """Detect + identify in one call (what the GUI and Job use)."""
    return identify_all(detect_raw_disks())
