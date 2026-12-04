"""Central configuration. Change values here, not inside the other modules."""
import os

APP = "Secure Data Sanitization Tool"
VERSION = "MVP 1.0 (modular)"
AUTHORS = "Vallabh & Apoorv"

# --- paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CERT_DIR = os.path.join(BASE_DIR, "certificates")
LOG_DIR = os.path.join(BASE_DIR, "logs")
CERT_BASENAME = "SANITIZATION_CERTIFICATE"

# --- disk I/O
CHUNK = 4 * 1024 * 1024                 # write/read block size (multiple of 512 and 4096)
PRE_SAMPLE_BYTES = 64 * 1024 * 1024     # how much existing data is sampled BEFORE the wipe

# --- fresh volume created after sanitization (so the certificate can be stored on the drive)
VOLUME_LABEL = "SANITIZED"
FILESYSTEM = "exFAT"

# --- safety policy
ALLOWED_BUS_TYPES = ("usb", "file backed virtual")      # only these can ever be targeted
# Entries Windows creates by itself on any brand-new volume. They count as "essential system files".
ALLOWED_SYSTEM_ENTRIES = {"system volume information", "$recycle.bin"}

REFERENCES = ["NIST SP 800-88 Rev. 2", "IEEE 2883"]

# --- flowchart steps (indexes are used by job.py and gui.py)
STEPS = ["1. Select storage space", "2. Detect drives", "3. Identify drive", "4. Check methods",
         "5. Safety validation", "6. User confirmation", "7. Sanitize", "8. Verify (read-back)",
         "9. Certificate saved"]
(STEP_REGION, STEP_DETECT, STEP_IDENTIFY, STEP_METHODS, STEP_SAFETY,
 STEP_CONFIRM, STEP_SANITIZE, STEP_VERIFY, STEP_CERT) = range(9)
