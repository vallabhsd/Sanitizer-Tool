# Workflow, modules and data design

## Flowchart (matches the live flowchart in the window)
```
 [1 Select storage space]  gui.py / cli.py     256 MB / 1 GB / custom / full   (overwrite only)
        |
 [2 Detect drives]         backends.py         Windows: drive_detection.py (PowerShell)
        |                                      Linux  : linux_ops.py (lsblk)
 [3 Identify drive]        identification.py   USB / NVMe / SATA SSD / HDD / virtual + family
        |
 [4 Check methods]         capabilities.py     hdparm -I / nvme id-ctrl  (what does the drive support?)
        |                  method_checker.py   AVAILABLE / BLOCKED / LINUX ONLY / NOT SUPPORTED, recommendation
        |
 [5 Safety validation]     safety.py ----> BLOCKED? --yes--> stop (red row, Start disabled)
        |no
 [6 User confirmation]     gui.py / cli.py     type ERASE  (internal drive: ERASE <device>)  --cancel--> stop
        |
        |  job.py re-checks identity + safety immediately before any write      (--dry-run stops here)
        v
 [7 Sanitize]              engine.py           overwrite  : sample -> prepare (diskpart clean / unmount) -> zero-fill
                           hw_erase.py         hardware   : fingerprint -> unmount -> hdparm / nvme command + polling
        |
 [8 Verify]                verification.py     overwrite: every byte zero | hardware: sampled before/after comparison
        |
 [9 Certificate]           removable : volume_setup.py / linux_ops.py -> fresh volume -> fresh_state.py -> certificate on drive
                           internal  : leave blank -> fresh_state.inspect_blank_drive -> certificate on host
                           certificate.py      JSON + TXT + SHA-256 (+ optional extra folder)
```
Start-up (before step 1): `main.py` -> elevation -> `bootstrap.py` checks / installs requirements.

## Module responsibilities
| Module | Responsibility | Talks to Windows? |
|---|---|---|
| bootstrap | start-up checks, auto-install (pip, apt-get) | pip / apt |
| backends | all OS-specific code behind one interface | - |
| linux_ops | lsblk, unmount, partprobe, cert volume | yes (Linux) |
| capabilities | parse hdparm -I / nvme id-ctrl | no (pure parsers) |
| hw_erase | ATA / NVMe command sequences + polling | via injected runner |
| config | constants and policy values | no |
| utils | hashing, PowerShell, admin check | yes (PowerShell) |
| logger | append to logs/sanitizer.log | no |
| drive_detection | list disks | yes |
| identification | classify / normalise | no |
| method_checker | method table + feasibility | no |
| safety | allow / block rules, path guard | no |
| engine | diskpart clean, zero-fill | yes - destructive |
| verification | read-back | raw read |
| volume_setup | partition + format + drive letter | yes |
| fresh_state | brand-new-state check | reads volume root |
| event_log | hash chain | no |
| certificate | build / render / save / verify | writes files |
| job | order of operations, error handling | via the modules above |
| gui | window | no logic |

Because `job.py` receives `scan`, `cleaner`, `creator` and `root_of` as parameters, the whole flow is
tested on any computer with a file standing in for the disk (`tests/test_modules.py`).

## Data design
Drive record (dict): `number, path, model, serial, size, bus, style, sector, is_system, is_boot,
readonly, letters, type`.

Certificate (`SANITIZATION_CERTIFICATE.json`): `certificate_id, issued_at, tool, operator,
host{name,os}, device{...}, method{name,nist_level,region_bytes,full_device,duration_seconds},
verification{before,after}, result, warnings[], errors[], recovery_tool_test,
drive_state_after{drive_letter,filesystem,label,entries_before_certificate,unexpected_entries,
factory_fresh,note}, references[], events[{time,step,status,detail,hash}], event_chain_head`.

Integrity: `<file>.json.sha256` holds the SHA-256 of the JSON file; each event's `hash` is
SHA-256(previous hash + event), so the order and content of the action log are tamper-evident.
(Detects changes; does not prove who issued it - a digital signature would be needed for that.)
