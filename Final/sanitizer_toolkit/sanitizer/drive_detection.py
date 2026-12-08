"""STEP 1 - Drive detection.

Asks Windows (PowerShell Get-Disk / Get-PhysicalDisk) for every disk it can see.
Returns the RAW answer; deciding what each disk *is* happens in identification.py.
"""
import json

from .utils import run_ps

PS_DETECT = r'''
$ErrorActionPreference = 'SilentlyContinue'
$phys = @(Get-PhysicalDisk)
$r = @(Get-Disk | ForEach-Object {
  $n = $_.Number
  $pd = $phys | Where-Object { $_.DeviceId -eq "$n" } | Select-Object -First 1
  [pscustomobject]@{
    Number = [int]$n; Model = [string]$_.FriendlyName; Serial = ([string]$_.SerialNumber).Trim()
    Size = [int64]$_.Size; Bus = [string]$_.BusType; Style = [string]$_.PartitionStyle
    IsSystem = [bool]$_.IsSystem; IsBoot = [bool]$_.IsBoot; ReadOnly = [bool]$_.IsReadOnly
    Sector = [int]$_.LogicalSectorSize; Media = [string]$pd.MediaType
    Letters = @(Get-Partition -DiskNumber $n | ForEach-Object { [string]$_.DriveLetter } | Where-Object { $_ -match '^[A-Za-z]$' })
  }
})
ConvertTo-Json -InputObject $r -Depth 3 -Compress
'''


def detect_raw_disks():
    """Return a list of raw dicts (one per disk) exactly as PowerShell reported them."""
    rc, out = run_ps(PS_DETECT)
    out = out.strip()
    if rc != 0 or "[" not in out:
        raise RuntimeError("Drive query failed: " + out[:300])
    data = json.loads(out[out.find("["):])
    return data if isinstance(data, list) else [data]
