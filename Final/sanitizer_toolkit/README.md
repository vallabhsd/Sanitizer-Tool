# Secure Data Sanitization Tool - Windows + Linux
Authors: **Vallabh and Apoorv** - B.Tech Capstone, Milestone 2

One tool, two editions that share the same code:

| | Windows edition | Linux edition (Live USB) |
|---|---|---|
| Run | `py main.py` | `sudo -E python3 main.py` |
| Drives you can sanitize | USB drives, virtual (VHD) disks | USB / loop drives by default; **internal HDD / SATA SSD / NVMe** with `--allow-internal` |
| Methods | Overwrite (zero-fill) | **ATA Secure Erase, ATA Enhanced Secure Erase, ATA Sanitize (block / crypto / overwrite), NVMe Sanitize (block / crypto), NVMe Format NVM (user data / crypto erase)** + overwrite |
| Why | `hdparm` / `nvme-cli` do not exist on Windows | the proper place to run drive-level commands (matches the Milestone 1 plan) |

Both show the same window: a live flowchart on the left and, on the right, **choose storage space ->
pick drive -> identification -> methods -> safety -> confirm -> sanitize -> verify -> certificate**.

## Run it
```
Windows :  py main.py
Linux   :  sudo -E python3 main.py            (see INSTRUCTIONS.md for the Live USB walk-through)
```
On start the tool automatically asks for Administrator/root permission, checks everything it needs
(Python, tkinter, PowerShell/diskpart or lsblk/hdparm/nvme-cli/parted, and anything in
`requirements.txt`) and **installs missing tools** (Linux: `apt-get`; Python packages: `pip`).

| Option | Meaning |
|---|---|
| `--dry-run` | plan, check safety, produce a certificate - **change nothing** (use this first!) |
| `--cli` | console workflow instead of the window (also used automatically when there is no display) |
| `--allow-internal` | Linux only: allow internal HDD/SSD/NVMe drives as targets (stronger confirmation required) |
| `--list` | show detected drives and whether each is ALLOWED or BLOCKED |
| `--test` | run the 85 automated tests (fake disks and fake commands - nothing real is touched) |
| `--noadmin` | open the window without elevation (wiping stays disabled) |

## Methods
| Method | How it runs | NIST level |
|---|---|---|
| ATA Secure Erase / Enhanced | `hdparm --security-set-pass`, `--security-erase[-enhanced]` | Purge |
| ATA Sanitize (block erase / crypto scramble / overwrite) | `hdparm --sanitize-*`, progress via `--sanitize-status` | Purge |
| NVMe Sanitize (block erase / crypto erase) | `nvme sanitize --sanact=2/4`, progress via `nvme sanitize-log` | Purge |
| NVMe Format NVM (user data erase / crypto erase) | `nvme format --ses=1/2` | Purge |
| Overwrite with zeros (full or partial) | built-in raw writer | Clear (best-effort on flash) |

The tool asks each drive what it supports (`hdparm -I`, `nvme id-ctrl`), shows every method as
**AVAILABLE / BLOCKED / LINUX ONLY / NOT SUPPORTED** with the reason (for example *drive is FROZEN*),
recommends the strongest available one, and lets you click another. Details: `docs/HARDWARE_METHODS.md`.

## Safety (read this)
- **Windows:** only USB / virtual disks. System/boot disks, the disk holding `C:`, the disk this tool runs from
  and every internal drive are blocked.
- **Linux:** a drive with anything mounted at `/ /boot /boot/efi /home /usr /var /etc /opt` or swap, the
  **live boot medium**, and the drive holding this tool are always blocked. Internal drives are blocked unless
  you start with `--allow-internal`; then you must type `ERASE <device>` (for example `ERASE sda`).
- Writes only go to physical-drive paths; model/serial/size are re-checked right before anything is written.
- A typed confirmation is always required. `--dry-run` never modifies anything.
- A booted Live USB sees your laptop's internal disk as "not mounted" - that is why internal drives need
  the explicit flag and the typed device name. **Double-check the model and serial on screen.**

## After sanitization: "brand-new device" state
- **Removable drives (and Windows USB):** a fresh empty volume (label `SANITIZED`) is created, checked to contain only
  essential system entries (no user data), and the certificate is saved **on the drive**.
- **Internal drives (Linux):** left completely blank (no partition table, no filesystem) like a new unformatted
  drive - verified with `lsblk`/`blkid`. The certificate is saved on the host, plus an optional extra folder
  (a Live session forgets its files on reboot, so use **Extra certificate folder...** to save onto another USB).

## Verification
- **Overwrite:** the whole overwritten region is read back; every byte must be zero.
- **Hardware methods:** 64 sample blocks (first, last, spread, pseudo-random) are fingerprinted before and after.
  PASS = no block that held data is unchanged. If the sampled blocks were already empty the result is
  **INCONCLUSIVE**, never PASS. After a crypto erase, data reads as garbage, so "all zero" would be the wrong test.

## Certificate
JSON + readable TXT + `.sha256`, containing device identity, method and exact commands, verification result,
errors and warnings, the post-sanitization drive state, and a **hash-chained action log**. **Verify a certificate...**
re-computes the file hash and the chain (changes are detected; this is not a digital signature).

## Project structure
```
main.py                     the only file you run
requirements.txt            (no packages needed; anything listed is auto-installed)
INSTRUCTIONS.md             Windows demo + Linux Live USB walk-through + troubleshooting
sanitizer/
  config.py                 constants, steps, paths, policy flags
  bootstrap.py              start-up checks + auto-install
  backends.py               Windows / Linux backends (all OS-specific code behind one interface)
  drive_detection.py        Windows detection (PowerShell)
  linux_ops.py              Linux: lsblk, unmount, partition refresh, certificate volume
  identification.py         drive type + family (ata / nvme / usb / virtual)
  capabilities.py           parse hdparm -I and nvme id-ctrl
  method_checker.py         method table, status, recommendation
  safety.py                 allow / block rules, path guard, confirmation phrase
  hw_erase.py               the hardware command sequences
  engine.py                 overwrite + dispatcher
  verification.py           zero read-back + sampled comparison
  volume_setup.py           Windows: fresh volume
  fresh_state.py            brand-new-state checks
  event_log.py              hash-chained log
  certificate.py            build / save / verify
  job.py                    the workflow (no window code, no platform code)
  gui.py  cli.py            window / console
tests/test_modules.py       85 automated tests
docs/                       WORKFLOW.md, HARDWARE_METHODS.md, TEST_CASES.md
certificates/  logs/        created at run time
```

## What is verified and what is not (state this honestly in your report)
| Area | Status |
|---|---|
| Linux backend on a **real block device** (loop device): detection, safety rules, overwrite, full read-back, dry run, certificate | Executed and observed |
| ATA / NVMe command sequences, status polling, frozen/locked handling, password clean-up, sampled verification | Implemented per documented `hdparm` / `nvme-cli` usage and tested against **simulated command output** |
| ATA / NVMe commands on **real SSD / HDD / NVMe hardware** | **Not yet validated** - needs a spare drive. Firmware quirks, USB bridges and BIOS freeze-locks can change behaviour |
| Windows edition and the window (tkinter) | Window logic exercised with a stand-in; **not run on real Windows** by the authors of this build |
| Certificate volume on a real USB under Linux | partition + mkfs verified; mount not verifiable in the build sandbox (kernel lacked vfat) |
| Digital signature of certificates, SED/Opal management, recovery-tool test (Recuva/PhotoRec) | Future work / manual step |

## Limitations
- Overwrite of USB flash / SSD is NIST **Clear**, not **Purge**: wear-levelling can keep data the host cannot reach.
- Hardware erase trusts drive firmware; sampled verification cannot prove every block.
- ATA Secure Erase cannot run on a **frozen** drive (BIOS lock) - the tool says so and explains how to unfreeze.
- Many USB bridges block ATA commands; such drives fall back to overwrite.
- Time: overwrite = bytes / sustained write speed; hardware erase = whatever the drive's firmware needs.
