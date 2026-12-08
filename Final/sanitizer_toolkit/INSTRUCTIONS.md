# Instructions

## A. Windows (USB drives and virtual disks)
1. Install Python 3.9+ (python.org; tick *Add to PATH*; keep *tcl/tk and IDLE*) - once.
2. Extract the zip anywhere except the USB you will wipe. Plug in the disposable USB.
3. `py main.py` -> click **Yes** on the Administrator prompt.
4. Window: choose storage space -> click the USB -> (overwrite is the available method) -> **Start sanitization...** ->
   type `ERASE`. The certificate ends up on the USB (volume **SANITIZED**) and in `certificates\`.
5. **Verify a certificate...** -> AUTHENTIC. Change one character in the `.json` and verify again -> TAMPERED.
Internal drives are always blocked on Windows. For ATA/NVMe methods use Linux (section B).

## B. Linux Live USB (ATA Secure Erase, ATA Sanitize, NVMe Sanitize, NVMe Format)
**Safest order: 1) dry run  2) a spare/disposable drive  3) only then anything you care about.**

1. **Make a live USB** (Ubuntu Desktop ISO + Rufus / balenaEtcher / `dd`) and boot a computer from it
   ("Try Ubuntu"). Connect to the network (needed once for `apt`).
2. **Get the toolkit onto the live session**: copy `sanitizer_toolkit` from a second USB, or download it again.
   Do not run it from the drive you are going to erase (the tool blocks that).
3. Open a terminal in the toolkit folder and run a **dry run**:
   ```
   sudo -E python3 main.py --dry-run
   ```
   The tool installs what it needs (`hdparm`, `nvme-cli`, `parted`, `dosfstools`, `python3-tk`) and opens the window.
   (`--cli` gives the same flow in the terminal.)
4. Click your target drive. Read **Drive identification** (model, serial, size) - make sure it is the right one.
5. Look at the **methods table**. Every method shows AVAILABLE / BLOCKED / NOT SUPPORTED and why. The strongest
   AVAILABLE method is pre-selected; click another row to choose it. Hardware methods always erase the whole drive.
6. **Start sanitization...**, type `ERASE`. In dry-run the certificate lists the exact commands that *would* run.
7. For the real thing, start without `--dry-run`:
   - USB / loop / SD drives: `sudo -E python3 main.py`
   - **Internal HDD / SSD / NVMe:** `sudo -E python3 main.py --allow-internal` and type `ERASE <device>` (e.g. `ERASE sda`).
8. Wait. Secure erase / sanitize time is decided by the drive (the table shows the drive's own estimate for ATA).
   The progress bar shows elapsed time; sanitize operations also show the drive's percentage.
9. Result popup + certificate. Use **Extra certificate folder...** *before* starting to also save a copy onto another
   USB - a live session forgets `certificates/` when it reboots.

### If a method says BLOCKED
| Reason | What to do |
|---|---|
| Drive is **FROZEN** | The BIOS froze ATA security at boot. Suspend and wake the PC (`sudo systemctl suspend`) or hot-unplug and re-plug the SATA drive, then **Rescan**. ATA *Sanitize* methods are not affected by this freeze. |
| ATA security already enabled / locked | A password is set on the drive. Disable it first with the existing password (`hdparm --user-master u --security-disable <password> /dev/sdX`). |
| hdparm / nvme-cli not installed | Install them (`sudo apt install hdparm nvme-cli`) and Rescan. |
| NOT SUPPORTED on a USB drive | The USB bridge hides ATA commands - overwrite is the available method. |

### If an ATA Secure Erase is interrupted
The tool removes its temporary password on failure. If power was lost mid-erase the drive can stay locked with the
tool's password. Unlock it with `hdparm --user-master u --security-disable SanitizeTmp1 /dev/sdX` (see `docs/HARDWARE_METHODS.md`).

## C. Evidence for your report
`python3 main.py --test` output (85 tests), `--list` output, a **dry-run** certificate, the window at each stage
(methods table with statuses, BLOCKED internal drives), the confirmation popup, the log, the final certificate `.txt`,
the verification popups (OK and tampered). Fill `docs/TEST_CASES.md` only with what you actually observe.

## D. Troubleshooting
| Symptom | Fix |
|---|---|
| `tkinter is missing` | Windows: Python installer > Modify > tcl/tk. Linux: `sudo apt install python3-tk` or use `--cli` |
| `[FAIL]` line at start | follow the hint beside it, run again |
| Start button disabled | drive is BLOCKED (read the banner), no AVAILABLE method selected, storage space invalid, or not admin/root |
| Linux: window does not open over `sudo` | use `sudo -E` (keeps `DISPLAY`), or `--cli` |
| "Access denied" (Windows) | close Explorer windows on the USB, replug, retry |
| Certificate could not be saved on the drive | it is still in `certificates/`; create a volume by hand and copy the files |
| Verification INCONCLUSIVE | the sampled blocks were empty before the erase - write some data first if you need proof |
