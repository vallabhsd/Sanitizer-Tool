"""What can this drive actually do? Parses `hdparm -I` (ATA) and `nvme id-ctrl` (NVMe).

The parsers are pure functions (text in, dict out) so they can be tested with sample output.
probe() runs the real commands and is used only on Linux.
"""
import re
import shutil

from .identification import controller_path


# ------------------------------------------------------------------ ATA (hdparm -I)
def _flag(block, word):
    """hdparm prints 'not<TAB>frozen' / '<TAB>frozen'. Returns True if the word is present WITHOUT 'not'."""
    m = re.search(rf"^\s*(not\s+)?{word}\b.*$", block, re.M)
    return None if not m else (m.group(1) is None)


def parse_hdparm_identify(text):
    info = {"present": False, "model": "", "serial": "", "security_supported": False,
            "security_enabled": False, "security_locked": False, "security_frozen": False,
            "enhanced_erase_supported": False, "secure_erase_minutes": None,
            "enhanced_erase_minutes": None, "sanitize_supported": False,
            "sanitize_block": False, "sanitize_crypto": False, "sanitize_overwrite": False}
    if not text or "Security:" not in text and "Model Number" not in text:
        return info
    info["present"] = True
    m = re.search(r"Model Number:\s*(.+)", text)
    info["model"] = m.group(1).strip() if m else ""
    m = re.search(r"Serial Number:\s*(.+)", text)
    info["serial"] = m.group(1).strip() if m else ""
    sec_m = re.search(r"^Security:[ \t]*\n((?:[ \t]+.*\n?)*)", text, re.M)
    sec = sec_m.group(1) if sec_m else ""
    info["security_supported"] = bool(re.search(r"^\s*supported\s*$", sec, re.M))
    info["security_enabled"] = bool(_flag(sec, "enabled"))
    info["security_locked"] = bool(_flag(sec, "locked"))
    info["security_frozen"] = bool(_flag(sec, "frozen"))
    info["enhanced_erase_supported"] = "supported: enhanced erase" in sec
    m = re.search(r"(\d+)\s*min for SECURITY ERASE UNIT", sec)
    info["secure_erase_minutes"] = int(m.group(1)) if m else None
    m = re.search(r"(\d+)\s*min for ENHANCED SECURITY ERASE UNIT", sec)
    info["enhanced_erase_minutes"] = int(m.group(1)) if m else None
    info["sanitize_supported"] = "SANITIZE feature set" in text
    info["sanitize_block"] = "BLOCK_ERASE_EXT" in text
    info["sanitize_crypto"] = "CRYPTO_SCRAMBLE_EXT" in text
    info["sanitize_overwrite"] = "OVERWRITE_EXT" in text
    return info


# ------------------------------------------------------------------ NVMe (nvme id-ctrl)
def _hex_field(text, name):
    m = re.search(rf"^\s*{name}\s*:\s*(0x[0-9a-fA-F]+|\d+)", text, re.M)
    return int(m.group(1), 0) if m else None


def parse_nvme_id_ctrl(text):
    info = {"present": False, "model": "", "serial": "", "sanicap": 0, "oacs": 0, "fna": 0,
            "sanitize_crypto": False, "sanitize_block": False, "sanitize_overwrite": False,
            "format_supported": False, "format_crypto": False}
    if not text or "oacs" not in text:
        return info
    info["present"] = True
    m = re.search(r"^\s*mn\s*:\s*(.+)$", text, re.M)
    info["model"] = m.group(1).strip() if m else ""
    m = re.search(r"^\s*sn\s*:\s*(.+)$", text, re.M)
    info["serial"] = m.group(1).strip() if m else ""
    sanicap, oacs, fna = (_hex_field(text, n) or 0 for n in ("sanicap", "oacs", "fna"))
    info.update(sanicap=sanicap, oacs=oacs, fna=fna,
                sanitize_crypto=bool(sanicap & 0x1), sanitize_block=bool(sanicap & 0x2),
                sanitize_overwrite=bool(sanicap & 0x4),
                format_supported=bool(oacs & 0x2), format_crypto=bool(fna & 0x4))
    return info


# ------------------------------------------------------------------ probing (Linux only)
def probe(d, run, which=shutil.which):
    """Ask the drive what it supports. Returns {'probed', 'tools', 'ata'|'nvme', 'errors'}."""
    caps = {"probed": True, "tools": {"hdparm": bool(which("hdparm")), "nvme": bool(which("nvme"))},
            "ata": None, "nvme": None, "errors": []}
    fam = d.get("family")
    if fam == "nvme":
        if caps["tools"]["nvme"]:
            rc, out = run(["nvme", "id-ctrl", controller_path(d["path"])])
            caps["nvme"] = parse_nvme_id_ctrl(out)
            if rc != 0:
                caps["errors"].append("nvme id-ctrl failed: " + out.strip()[-120:])
        else:
            caps["errors"].append("nvme-cli not installed")
    elif fam in ("ata", "usb"):
        if caps["tools"]["hdparm"]:
            rc, out = run(["hdparm", "-I", d["path"]])
            caps["ata"] = parse_hdparm_identify(out)
            if rc != 0 and not caps["ata"]["present"]:
                caps["errors"].append("hdparm -I gave no ATA identify data (USB bridge / not ATA)")
        else:
            caps["errors"].append("hdparm not installed")
    return caps
