# Test cases (automated: `python3 main.py --test` / `py main.py --test`) - 85 automated tests - fill the "Actual" column ONLY with what you really observe

## Automated (run_tests.bat) - paste your own console output as evidence
| ID | Scenario | Expected | Actual | Status |
|----|----------|----------|--------|--------|
| A01 | USB drive passes safety check | Allowed | | |
| A02 | System / boot disk | Blocked | | |
| A03 | Disk holding the Windows letter | Blocked | | |
| A04 | Internal NVMe / SATA / RAID | Blocked | | |
| A05 | Read-only disk | Blocked | | |
| A06 | Virtual (VHD) disk | Allowed | | |
| A07 | Disk identity changed between select and wipe | Detected | | |
| A08 | Non-physical-drive path as write target | Refused | | |
| A09 | Drive type classification | Correct types | | |
| A10 | Methods table: USB | only overwrite AVAILABLE | | |
| A11 | Methods table: NVMe | NVMe methods PLANNED | | |
| A12 | Zero-fill then read-back | 0 non-zero bytes | | |
| A13 | Partial wipe | rest untouched | | |
| A14 | Short read is not a PASS | FAIL | | |
| A15 | Brand-new state: only system entries | factory_fresh true | | |
| A16 | Brand-new state: user file present | factory_fresh false | | |
| A17 | Hash chain intact / tampered | OK / broken | | |
| A18 | Certificate hash OK / edited | OK / mismatch | | |
| A19 | Full job on fake disk | PASS, certificate saved | | |
| A20 | Identity change / system disk -> no write | disk unchanged | | |
| A21 | diskpart clean fails | FAILED, error recorded | | |
| A22 | Volume creation fails | local certificate still issued | | |
| A23 | requirements.txt parsing ignores comments | clean list | | |
| A24 | Missing package detected / reported | reported | | |
| A25 | No third-party packages needed | OK line | | |

## Manual (Windows, real USB or VHD)
| ID | Scenario | Expected | Actual | Status |
|----|----------|----------|--------|--------|
| M00 | py main.py start-up checks | all [OK], window opens | | |
| M01 | py main.py --list | C: disk BLOCKED, USB ALLOWED | | |
| M02 | Click a BLOCKED disk | Start disabled, red banner | | |
| M03 | Cancel the ERASE popup | nothing written | | |
| M04 | 256 MB wipe | PASS, 0 non-zero bytes after | | |
| M05 | USB after wipe | opens as SANITIZED, certificate present | | |
| M06 | Certificate brand-new-state line | YES | | |
| M07 | Verify certificate | AUTHENTIC | | |
| M08 | Edit certificate, verify | TAMPERED | | |
| M09 | Run without Administrator (--noadmin) | wipe disabled | | |

## Performance (real numbers from the log / certificate)
| Drive | Region | Overwrite time (s) | Speed (MB/s) | Non-zero after |
|-------|--------|--------------------|--------------|----------------|
| | | | | |


## Linux / hardware (spare drive ONLY - start with --dry-run)
| ID | Scenario | Expected | Actual | Status |
|----|----------|----------|--------|--------|
| L01 | `--list` on the Live USB | system disk BLOCKED, live medium BLOCKED, internal BLOCKED | | |
| L02 | Dry run on a spare SATA SSD | commands listed, drive unchanged | | |
| L03 | Methods table on a SATA SSD | ATA methods AVAILABLE / BLOCKED with reasons | | |
| L04 | Frozen drive | secure erase BLOCKED "FROZEN"; after suspend/wake becomes AVAILABLE | | |
| L05 | ATA Secure Erase on spare drive | PASS, security disabled afterwards | | |
| L06 | ATA Sanitize (block erase) | progress shown, PASS | | |
| L07 | NVMe Sanitize on spare NVMe | progress shown, PASS | | |
| L08 | NVMe Format NVM | PASS | | |
| L09 | Internal drive without --allow-internal | BLOCKED | | |
| L10 | Internal drive with --allow-internal, wrong confirmation text | aborted, nothing written | | |
| L11 | USB flash drive | ATA methods NOT SUPPORTED, overwrite AVAILABLE | | |
| L12 | Drive left blank after hardware erase | brand-new state YES | | |
| L13 | Verification on an empty drive | INCONCLUSIVE (not PASS) | | |
