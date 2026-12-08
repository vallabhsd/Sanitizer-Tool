# Hardware sanitization methods (Linux edition)

All sequences live in `sanitizer/hw_erase.py`; capability parsing in `sanitizer/capabilities.py`;
status/recommendation in `sanitizer/method_checker.py`.

## How a method becomes AVAILABLE
1. `hdparm -I <dev>` (ATA / SATA / USB-SAT) or `nvme id-ctrl <controller>` (NVMe) is parsed.
2. Capability flags: ATA - Security feature set, enhanced erase, SANITIZE (BLOCK_ERASE_EXT, CRYPTO_SCRAMBLE_EXT,
   OVERWRITE_EXT); NVMe - SANICAP bits (crypto / block / overwrite), OACS bit 1 (Format NVM), FNA bit 2 (crypto erase).
3. Blockers are checked: ATA security **frozen**, **locked**, or **already enabled**; missing tool.
4. The strongest AVAILABLE method is recommended: NVMe sanitize block -> crypto -> format; ATA sanitize block ->
   crypto -> enhanced erase -> secure erase -> sanitize overwrite; overwrite last.

## ATA Secure Erase / Enhanced Secure Erase
```
hdparm -I /dev/sdX                                         # refuse if frozen / locked / enabled / unsupported
hdparm --user-master u --security-set-pass SanitizeTmp1 /dev/sdX
hdparm -I /dev/sdX                                         # confirm "enabled"
hdparm --user-master u --security-erase[-enhanced] SanitizeTmp1 /dev/sdX     # long-running
hdparm -I /dev/sdX                                         # confirm security disabled again
```
On any failure after the password was set the tool runs `hdparm --user-master u --security-disable SanitizeTmp1`.
**If power is lost mid-erase** the drive can remain locked: run that same command manually.
The password is `ATA_TEMP_PASSWORD` in `config.py`.

## ATA Sanitize
```
hdparm --yes-i-know-what-i-am-doing --sanitize-block-erase /dev/sdX      # or --sanitize-crypto-scramble
                                                                         # or --sanitize-overwrite 0
hdparm --sanitize-status /dev/sdX                                        # polled until not "in progress"
```
Runs inside the drive; not blocked by the BIOS security freeze.

## NVMe Sanitize
```
nvme sanitize /dev/nvmeX --sanact=2      # 2 = block erase, 4 = crypto erase   (--force added when supported)
nvme sanitize-log /dev/nvmeX             # SPROG (progress) and SSTAT (status) polled until done
```
SSTAT bit 8 (Global Data Erased) is recorded when reported.

## NVMe Format NVM
```
nvme format /dev/nvmeXn1 --ses=1         # 1 = user data erase, 2 = crypto erase   (--force added when supported)
```

## Verification after a hardware erase
After these commands a drive may read zeros, 0xFF or random-looking data. The tool therefore fingerprints 64 blocks
(1 MiB each; first, last, spread and pseudo-random offsets) before and after. **PASS** = no block that held data is
unchanged. **FAIL** = at least one is unchanged. **INCONCLUSIVE** = none of the sampled blocks held data beforehand.
This is sampled evidence, not proof for every block.

## Validation status
Command sequences, parsing and error paths are covered by tests that use simulated `hdparm` / `nvme` output
(`tests/test_modules.py::TestHardwareErase`, `TestCapabilities`, `TestMethods`, `TestJobHardwareMethods`).
They have **not** been run against real SSD/HDD/NVMe hardware in this build. Before relying on them, test on a spare
drive, start with `--dry-run`, and record the results in `docs/TEST_CASES.md`.

## Reasons a real drive may refuse
Frozen by BIOS; USB bridge without SAT pass-through; vendor firmware that implements only part of the command set;
RAID/HBA controllers that hide the drive; self-encrypting drives with an existing Opal / ATA password.
