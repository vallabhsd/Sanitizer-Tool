"""STEP 8a - Give the wiped drive a fresh, empty volume.

A zero-filled drive has no filesystem, so Windows cannot open it. To leave the drive in a
usable, brand-new-looking state (and to store the certificate on it) we create ONE partition
and format it. diskpart is tried first, PowerShell is the fallback.
"""
import os
import subprocess
import tempfile
import time

from .config import FILESYSTEM, VOLUME_LABEL
from .utils import run_ps


def volume_root(letter):
    return letter + ":\\"


def find_letter(num, tries=10):
    """Wait for Windows to mount the new volume and report its drive letter."""
    for _ in range(tries):
        rc, out = run_ps(f"""
$l = (Get-Partition -DiskNumber {num} -ErrorAction SilentlyContinue | Where-Object {{ $_.DriveLetter }} | Select-Object -First 1).DriveLetter
Write-Output ('LETTER=' + $l)
""")
        if "LETTER=" in out:
            letter = out.split("LETTER=")[1].strip()[:1]
            if letter.isalpha():
                return letter.upper()
        time.sleep(1.5)
    return None


def _via_diskpart(num):
    fd, p = tempfile.mkstemp(suffix=".txt")
    with os.fdopen(fd, "w") as f:
        f.write(f"select disk {num}\nonline disk noerr\nattributes disk clear readonly noerr\n"
                f"convert mbr noerr\ncreate partition primary\n"
                f"format fs={FILESYSTEM.lower()} quick label={VOLUME_LABEL}\nassign\n")
    try:
        r = subprocess.run(["diskpart", "/s", p], capture_output=True, text=True, timeout=600)
    finally:
        os.remove(p)
    return (r.stdout or "") + (r.stderr or "")


def _via_powershell(num):
    rc, out = run_ps(f"""
$ErrorActionPreference = 'Stop'
Set-Disk -Number {num} -IsOffline $false -ErrorAction SilentlyContinue
Set-Disk -Number {num} -IsReadOnly $false -ErrorAction SilentlyContinue
$d = Get-Disk -Number {num}
if ($d.PartitionStyle -eq 'RAW') {{ Initialize-Disk -Number {num} -PartitionStyle MBR }}
$p = New-Partition -DiskNumber {num} -UseMaximumSize -AssignDriveLetter
Format-Volume -Partition $p -FileSystem {FILESYSTEM} -NewFileSystemLabel '{VOLUME_LABEL}' -Confirm:$false | Out-Null
""")
    return out


def create_volume(num):
    """Create the volume and return its drive letter. Raises RuntimeError with details on failure."""
    details = []
    for name, fn in (("diskpart", _via_diskpart), ("PowerShell", _via_powershell)):
        try:
            out = fn(num)
        except Exception as e:  # noqa
            out = str(e)
        letter = find_letter(num)
        if letter:
            return letter
        details.append(f"{name}: {out.strip()[-250:]}")
    raise RuntimeError("Could not create a volume on the drive. " + " | ".join(details))
