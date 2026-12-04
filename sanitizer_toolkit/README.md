# Secure Data Sanitization Tool (Windows)
Authors: **Vallabh and Apoorv** - B.Tech Capstone, Milestone 2 MVP

Sanitizes a **disposable USB drive (or virtual test disk)** through a guided window with a live
flowchart: choose storage space -> pick drive -> identify -> methods -> safety -> confirm ->
sanitize -> verify -> certificate saved on the drive.

## Run it
```bat
py main.py
```
(or double-click `main.py`). That is all. On start it automatically:
1. asks for **Administrator** permission (UAC prompt - click Yes),
2. checks Python, Windows, tkinter, PowerShell and diskpart, and **installs any missing packages**
   listed in `requirements.txt` (the tool needs none - standard library only),
3. opens the window and scans for drives.

Only prerequisite: **Python 3.9+** from python.org (tick *Add to PATH* and keep *tcl/tk and IDLE*),
or `winget install -e --id Python.Python.3.12`.

Other options: `py main.py --list` (show drives only), `py main.py --test` (automated tests on fake
disks), `py main.py --noadmin` (open the window, wiping disabled).

## What you do in the window
1. **Choose storage space**: 256 MB (quick demo), 1 GB, custom MB, or full drive.
2. **Select the drive** from the list (USB/virtual = green ALLOWED; internal disks = red BLOCKED).
3. Read the identification, the methods table and the "job can be done?" banner.
4. **Start sanitization**, type `ERASE`. Progress, read-back results and the certificate follow.

## Project structure
```
main.py                  the only file you run - connects every module
requirements.txt         (no packages needed; anything listed here is auto-installed)
INSTRUCTIONS.md          demo script + troubleshooting
sanitizer/
  config.py              constants, flowchart steps, paths, safety policy
  bootstrap.py           start-up checks + auto-install of requirements
  utils.py  logger.py    helpers, activity log (logs/sanitizer.log)
  drive_detection.py     ask Windows which disks exist
  identification.py      decide the drive type (USB / NVMe / SATA SSD / HDD / virtual)
  method_checker.py      methods AVAILABLE / PLANNED / NOT SUPPORTED + feasibility
  safety.py              system protection + allow-list
  engine.py              destructive part: diskpart clean + zero-fill
  verification.py        read-back check (non-zero bytes + SHA-256)
  volume_setup.py        fresh empty volume on the wiped drive
  fresh_state.py         "brand-new device" check
  event_log.py           hash-chained, tamper-evident action log
  certificate.py         build / save / verify the certificate
  job.py                 runs the sanitization steps in order (no window code)
  gui.py                 the window
tests/test_modules.py    32 automated tests (fake disks = temp files)
docs/                    WORKFLOW.md (flowchart, data design), TEST_CASES.md (fill with real results)
certificates/            local copy of every certificate issued
```

## System protection
A disk can be targeted only if: Windows does not flag it System/Boot; it does not hold the Windows
drive letter or the drive this tool runs from; it is not read-only; and it is **USB or a virtual
disk** (internal SATA/NVMe/RAID are always blocked). Raw writes go only to `\\.\PhysicalDriveN`;
model/serial/size are re-checked right before any write; `ERASE` must be typed.

## Brand-new device state
After the wipe and verification the tool creates one fresh exFAT volume (label `SANITIZED`), lists it,
and confirms it holds **only essential system entries** (`System Volume Information`, `$RECYCLE.BIN`)
and no user data. The result is recorded in the certificate, which is saved on the drive.

## Implemented vs simulated vs future work
| Feature | Status |
|---|---|
| Detection, identification, methods, safety, zero-fill overwrite, read-back verification | Implemented |
| Fresh volume + brand-new-state check, certificate on drive, SHA-256, hash-chained log, verifier | Implemented |
| Auto start-up checks / requirement installer | Implemented |
| ATA Secure Erase / Sanitize, NVMe Sanitize / Format NVM | Shown as PLANNED only (needs Linux Live USB + hdparm / nvme-cli) |
| Cryptographic erase, digital signature of certificate | Future work |
| Recovery-tool test (Recuva / PhotoRec) | Manual step |

## Limitations
- USB flash has no secure-erase command: overwrite is NIST **Clear**, not **Purge**; wear-levelling can
  leave data the host cannot reach. Read-back goes through the OS and may be cached.
- Only the chosen region is verified; partial wipes are labelled PARTIAL in the certificate.
- Time = bytes written / sustained write speed (a full 64 GB USB can take 40+ minutes).
- Unit tests use fake disks; the Windows-specific parts and the window must be validated on your
  own machine - record what actually happens.
