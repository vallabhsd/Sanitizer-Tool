"""Secure Data Sanitization Tool - modular package (Windows + Linux).

Module map (see docs/WORKFLOW.md):
    config              constants, flowchart step names, paths, safety policy, runtime flags
    bootstrap           start-up checks + auto-install (pip packages, Linux tools via apt)
    utils / logger      helpers, activity log
    backends            platform backends: Windows (PowerShell/diskpart) and Linux (lsblk/hdparm/nvme-cli)
    drive_detection     step 2  Windows: ask PowerShell which disks exist
    linux_ops           step 2  Linux: lsblk, unmount, partition refresh, certificate volume
    identification      step 3  decide what each drive is (USB / NVMe / SATA SSD / HDD / virtual)
    capabilities        step 4  ask the drive what it supports (hdparm -I / nvme id-ctrl parsers)
    method_checker      step 4  which methods are AVAILABLE / BLOCKED / LINUX ONLY / NOT SUPPORTED
    safety              step 5  protect the system; allow-list; typed-confirmation phrase
    hw_erase            step 7  ATA Secure Erase, ATA Sanitize, NVMe Sanitize, NVMe Format NVM
    engine              step 7  overwrite + method dispatcher
    verification        step 8  full zero read-back (overwrite) / sampled comparison (hardware erase)
    volume_setup        step 9  Windows: fresh volume for the certificate
    fresh_state         step 9  "brand-new device" checks
    event_log           tamper-evident, hash-chained action log
    certificate         step 9  build / render / save / verify the certificate
    job                 runs steps 5-9 in order (no window code, no platform code)
    gui / cli           the window / the console workflow
"""
