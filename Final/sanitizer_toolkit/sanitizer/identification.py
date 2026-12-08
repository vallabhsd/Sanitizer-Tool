"""STEP 3 - Drive identification (Windows and Linux).

Turns a raw operating-system record into ONE common drive dict used by every other module:
    id, platform, path, model, serial, size, bus, family, type, sector, removable, readonly,
    is_system, is_boot, letters (drive letters / mount points), mounts, style, number (Windows)
`family` groups drives by the command set they speak: ata | nvme | usb | virtual | other.
"""
import os

from .drive_detection import detect_raw_disks


def classify(bus, media):
    bus, media = (bus or "").lower(), (media or "").lower()
    if "virtual" in bus:
        return "Virtual disk (VHD/loop)"
    if bus == "nvme":
        return "NVMe SSD"
    if bus == "usb":
        return "USB flash drive / storage"
    if bus in ("sata", "ata", "sas", "raid", "scsi"):
        return "HDD" if media == "hdd" else "SATA SSD" if media == "ssd" else "SATA/ATA drive"
    return f"Other ({bus or 'unknown'})"


def family_of(bus):
    b = (bus or "").lower()
    if b == "nvme":
        return "nvme"
    if b == "usb":
        return "usb"
    if "virtual" in b:
        return "virtual"
    if b in ("sata", "ata", "sas", "scsi", "raid"):
        return "ata"
    return "other"


def controller_path(path):
    """/dev/nvme0n1 -> /dev/nvme0 (the NVMe controller node used by sanitize / id-ctrl)."""
    base = os.path.basename(path)
    i = base.rfind("n")
    if base.startswith("nvme") and i > 4 and base[i + 1:].isdigit():
        return os.path.join(os.path.dirname(path), base[:i])
    return path


# ------------------------------------------------------------------ Windows
def identify(raw):
    """Raw PowerShell record -> common drive dict."""
    letters = raw.get("Letters") or []
    letters = [letters] if isinstance(letters, str) else letters
    n = int(raw["Number"])
    bus = raw.get("Bus") or ""
    return {
        "id": n, "number": n, "platform": "windows",
        "path": rf"\\.\PhysicalDrive{n}",
        "model": (raw.get("Model") or "").strip(), "serial": (raw.get("Serial") or "").strip(),
        "size": int(raw.get("Size") or 0), "bus": bus, "family": family_of(bus),
        "style": raw.get("Style") or "", "sector": int(raw.get("Sector") or 512),
        "is_system": bool(raw.get("IsSystem")), "is_boot": bool(raw.get("IsBoot")),
        "readonly": bool(raw.get("ReadOnly")),
        "letters": [x.upper() for x in letters], "mounts": [x.upper() for x in letters],
        "removable": bus.lower() in ("usb", "file backed virtual"),
        "type": classify(bus, raw.get("Media")),
    }


def identify_all(raw_disks):
    return [identify(r) for r in raw_disks]


def scan_drives():
    """Windows: detect + identify in one call."""
    return identify_all(detect_raw_disks())


# ------------------------------------------------------------------ Linux
def _truthy(v):
    return v in (True, 1, "1", "true", "True")


def _collect_mounts(node):
    mps = node.get("mountpoints")
    mps = mps if mps is not None else [node.get("mountpoint")]
    res = [m for m in mps if m]
    for ch in node.get("children") or []:
        res += _collect_mounts(ch)
    return res


def identify_linux(node):
    """lsblk JSON node -> common drive dict."""
    name = node.get("name", "")
    path = node.get("path") or f"/dev/{name}"
    tran = (node.get("tran") or "").lower()
    if node.get("type") == "loop":
        bus = "File Backed Virtual"
    elif name.startswith("nvme"):
        bus = "NVMe"
    elif tran == "usb":
        bus = "USB"
    elif tran in ("sata", "ata"):
        bus = "SATA"
    elif tran:
        bus = tran.upper()
    else:
        bus = ""
    media = "HDD" if _truthy(node.get("rota")) else "SSD"
    # NOTE: the "hotplug" flag is deliberately ignored - internal SATA ports can report hotplug=1.
    removable = bus in ("USB", "File Backed Virtual") or (
        _truthy(node.get("rm")) and bus not in ("SATA", "NVMe", "SAS"))
    mounts = _collect_mounts(node)
    return {
        "id": path, "number": None, "platform": "linux", "path": path, "name": name,
        "model": (node.get("model") or "").strip(), "serial": (node.get("serial") or "").strip(),
        "size": int(node.get("size") or 0), "bus": bus, "family": family_of(bus),
        "style": "", "sector": int(node.get("log-sec") or 512),
        "is_system": False, "is_boot": False, "readonly": _truthy(node.get("ro")),
        "letters": mounts, "mounts": mounts, "removable": removable,
        "type": classify(bus, media),
    }
