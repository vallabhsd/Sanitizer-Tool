"""Central configuration. Change values here, not inside the other modules."""
import os
import sys

APP = "Secure Data Sanitization Tool"
VERSION = "2.0 (Windows + Linux)"
AUTHORS = "Vallabh & Apoorv"

IS_WINDOWS = os.name == "nt"
IS_LINUX = sys.platform.startswith("linux")

# --- runtime policy (set by main.py from command-line flags)
POLICY = {
    "allow_internal": False,   # Linux only: allow internal HDD/SSD/NVMe drives as targets (--allow-internal)
    "dry_run": False,          # show / record commands but change nothing (--dry-run)
}

# --- paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CERT_DIR = os.path.join(BASE_DIR, "certificates")
LOG_DIR = os.path.join(BASE_DIR, "logs")
CERT_BASENAME = "SANITIZATION_CERTIFICATE"

# --- disk I/O
CHUNK = 4 * 1024 * 1024                 # write/read block size (multiple of 512 and 4096)
PRE_SAMPLE_BYTES = 64 * 1024 * 1024     # existing data sampled BEFORE an overwrite
SAMPLE_BLOCKS = 64                      # blocks fingerprinted before/after a hardware erase
SAMPLE_BLOCK_SIZE = 1024 * 1024

# --- fresh volume created after sanitizing a removable drive (so the certificate can live on it)
VOLUME_LABEL = "SANITIZED"
FILESYSTEM = "exFAT"

# --- Windows safety policy
ALLOWED_BUS_TYPES = ("usb", "file backed virtual")      # only these can be targeted on Windows
# Entries Windows creates by itself on any brand-new volume ("essential system files").
ALLOWED_SYSTEM_ENTRIES = {"system volume information", "$recycle.bin"}

# --- Linux safety policy
LINUX_SYSTEM_MOUNTS = {"/", "/boot", "/boot/efi", "/home", "/usr", "/var", "/etc", "/opt", "[SWAP]"}
LINUX_LIVE_MOUNT_HINTS = ("/cdrom", "/run/live", "/lib/live/mount", "/run/archiso",
                          "/run/initramfs/live", "/isodevice", "/run/media/live")

# --- ATA Secure Erase needs a temporary password; it is removed again by the erase itself.
# If an erase is interrupted the drive stays locked with THIS password (see docs/HARDWARE_METHODS.md).
ATA_TEMP_PASSWORD = "SanitizeTmp1"

REFERENCES = ["NIST SP 800-88 Rev. 2", "IEEE 2883"]

# --- flowchart steps (indexes are used by job.py and gui.py)
STEPS = ["1. Select storage space", "2. Detect drives", "3. Identify drive", "4. Check methods",
         "5. Safety validation", "6. User confirmation", "7. Sanitize", "8. Verify",
         "9. Certificate saved"]
(STEP_REGION, STEP_DETECT, STEP_IDENTIFY, STEP_METHODS, STEP_SAFETY,
 STEP_CONFIRM, STEP_SANITIZE, STEP_VERIFY, STEP_CERT) = range(9)
