"""STEP 4 - Safety validation. Protects the computer's own system and files.

A disk may be targeted ONLY if every rule passes:
  1. Windows does not flag it as System or Boot disk.
  2. It does not hold the Windows drive letter (normally C:).
  3. It does not hold the drive this tool is running from.
  4. It is not read-only.
  5. Its bus type is USB or a file-backed virtual disk (internal SATA/NVMe are ALWAYS blocked).
Extra defence in depth: raw writes are only ever sent to a \\\\.\\PhysicalDriveN path.
"""
import os
import re

from .config import ALLOWED_BUS_TYPES, BASE_DIR

DEVICE_PATH_RE = re.compile(r"^\\\\\.\\PhysicalDrive\d+$")


def system_drive_letter():
    return os.environ.get("SystemDrive", "C:")[0].upper()


def tool_drive_letter():
    drive = os.path.splitdrive(BASE_DIR)[0]
    return drive[:1].upper() or None


def safety_check(d):
    """Return (allowed: bool, reason: str)."""
    if d["is_system"] or d["is_boot"]:
        return False, "System/boot disk"
    if system_drive_letter() in d["letters"]:
        return False, "Contains Windows drive"
    if tool_drive_letter() and tool_drive_letter() in d["letters"]:
        return False, "Contains the drive this tool runs from"
    if d["readonly"]:
        return False, "Read-only disk"
    if d["bus"].lower() in ALLOWED_BUS_TYPES:
        return True, "OK - removable/virtual test target"
    return False, f"Internal bus '{d['bus']}' blocked by policy"


def same_identity(a, b):
    """True if two records describe the same physical disk (disk numbers can shift on replug)."""
    return all(a[k] == b[k] for k in ("serial", "size", "model"))


def validate_device_path(path):
    """Only a physical-drive path is acceptable as a write target."""
    return bool(DEVICE_PATH_RE.match(path or ""))
