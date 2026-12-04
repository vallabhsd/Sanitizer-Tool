# Instructions

## Run
1. Install Python 3.9+ (python.org, tick *Add to PATH*, keep *tcl/tk and IDLE*) - one time only.
2. Extract the zip anywhere **except the USB you will wipe**.
3. Plug in the disposable USB (close Explorer windows showing it).
4. Run `py main.py` (or double-click `main.py`) and click **Yes** on the Administrator prompt.

The console shows the start-up checks ([OK] lines), then the window opens.

## 5-minute demo script
1. Window opens; step 1 (storage space) is green with **256 MB** selected - change it if you like.
2. The drive list fills in automatically: USB green/ALLOWED, internal disks red/BLOCKED (system protection).
3. Click the USB row: identification, methods table (ATA/NVMe NOT SUPPORTED on USB; overwrite AVAILABLE)
   and the feasibility banner appear.
4. **Start sanitization...** -> read the popup -> type `ERASE`.
5. Watch sample -> partition removal -> zero-fill -> read-back in the flowchart, bar and log.
6. A popup reports the result and the brand-new state. The USB reopens as **SANITIZED** with
   `SANITIZATION_CERTIFICATE.json / .txt / .json.sha256`.
7. **Open certificate**, then **Verify a certificate...** -> AUTHENTIC. Change one character in the
   `.json` with Notepad and verify again -> TAMPERED.

## Troubleshooting
| Symptom | Fix |
|---|---|
| Console says tkinter missing | Python installer > Modify > tick **tcl/tk and IDLE** |
| Console says a [FAIL] item | Follow the hint printed beside it, run `py main.py` again |
| UAC prompt declined | Run again and click Yes (raw disk access needs Administrator) |
| Start button disabled | Drive is BLOCKED (see banner), storage space invalid, or not Administrator |
| "Access denied" | Close Explorer windows on the USB, replug, retry |
| "Certificate storage" error in log | Certificate is still in `certificates\`. Fix the USB by hand: Win+X > Disk Management > initialize (MBR) > New Simple Volume > exFAT, then copy the certificate files onto it |
| Disk numbers differ from Disk Management | Normal; the tool re-checks model/serial/size and aborts safely if they differ |

## Evidence for your report
`py main.py --test` output, `py main.py --list` output, the window at each stage, the confirmation
popup, the log with before/after byte counts, the certificate `.txt`, the verification popups (OK and
tampered), the USB contents in Explorer, and `logs\sanitizer.log`. Record only what you actually see
and fill in `docs\TEST_CASES.md` with real results.
