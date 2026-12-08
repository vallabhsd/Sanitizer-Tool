"""Automated tests. Run:  python3 main.py --test      (or: python3 -m unittest discover -s tests -v)
They use temporary FILES as fake disks and FAKE command runners - no real drive is ever touched."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sanitizer import (bootstrap, capabilities, certificate, config as C, engine, event_log, fresh_state,
                       hw_erase, method_checker as mc, safety, verification)
from sanitizer.backends import Backend
from sanitizer.identification import classify, controller_path, identify, identify_linux
from sanitizer.job import Job

MB = 1048576

ATA_OK = """
/dev/sda:

ATA device, with non-removable media
\tModel Number:       Samsung SSD 860 EVO 500GB
\tSerial Number:      S3Z2NB0K123456X
Commands/features:
\tEnabled\tSupported:
\t   *\tSANITIZE feature set
\t   *\tCRYPTO_SCRAMBLE_EXT command
\t   *\tBLOCK_ERASE_EXT command
\t   *\tOVERWRITE_EXT command
Security: 
\tMaster password revision code = 65534
\t\tsupported
\tnot\tenabled
\tnot\tlocked
\tnot\tfrozen
\tnot\texpired: security count
\t\tsupported: enhanced erase
\t2min for SECURITY ERASE UNIT. 4min for ENHANCED SECURITY ERASE UNIT.
Logical Unit WWN Device Identifier: 5002538e40123456
"""
ATA_FROZEN = ATA_OK.replace("\tnot\tfrozen", "\t\tfrozen")
ATA_ENABLED = ATA_OK.replace("\tnot\tenabled", "\t\tenabled")
ATA_LOCKED = ATA_ENABLED.replace("\tnot\tlocked", "\t\tlocked")
ATA_NO_SEC = "\tModel Number: Foo\nSecurity: \n\tnot\tenabled\n\tnot\tlocked\n\tnot\tfrozen\n"
NVME_OK = """NVME Identify Controller:
vid       : 0x144d
sn        : S4EWNX0M123456
mn        : Samsung SSD 970 EVO 500GB
oacs      : 0x17
fna       : 0x4
sanicap   : 0x3
"""
NVME_BASIC = NVME_OK.replace("sanicap   : 0x3", "sanicap   : 0").replace("fna       : 0x4", "fna       : 0")


def read_all(path):
    with open(path, "rb") as f:
        return f.read()


def win(**kw):
    r = {"Number": 1, "Model": "SanDisk Ultra", "Serial": "ABC123", "Size": 8 * MB, "Bus": "USB",
         "Style": "MBR", "Sector": 512, "IsSystem": False, "IsBoot": False, "ReadOnly": False,
         "Media": "Unspecified", "Letters": ["E"]}
    r.update(kw)
    return identify(r)


def lin(**kw):
    n = {"name": "sdb", "path": "/dev/sdb", "type": "disk", "size": 8 * MB, "model": "Samsung SSD 860",
         "serial": "S3Z2", "tran": "sata", "rota": False, "rm": False, "hotplug": False, "ro": False,
         "log-sec": 512, "mountpoints": [None]}
    n.update(kw)
    return identify_linux(n)


class Fake:
    """Fake command runner: responses are (prefix, (rc, output) | list of outputs | callable)."""
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        for prefix, resp in self.responses:
            if cmd[:len(prefix)] == list(prefix):
                if kw.get("on_tick"):
                    kw["on_tick"](5.0)
                if callable(resp):
                    return resp(cmd)
                if isinstance(resp, list):
                    return (0, resp.pop(0) if len(resp) > 1 else resp[0])
                return resp
        return (0, "")

    def ran(self, *prefix):
        return any(c[:len(prefix)] == list(prefix) for c in self.calls)


# =================================================================== identification
class TestIdentification(unittest.TestCase):
    def test_types(self):
        self.assertEqual(classify("USB", ""), "USB flash drive / storage")
        self.assertEqual(classify("NVMe", "SSD"), "NVMe SSD")
        self.assertEqual(classify("SATA", "HDD"), "HDD")
        self.assertEqual(classify("SATA", "SSD"), "SATA SSD")
        self.assertIn("Virtual", classify("File Backed Virtual", ""))

    def test_windows_identify(self):
        d = win()
        self.assertEqual(d["path"], r"\\.\PhysicalDrive1")
        self.assertEqual((d["platform"], d["family"], d["removable"]), ("windows", "usb", True))

    def test_linux_identify_types(self):
        self.assertEqual(lin(rota=True)["type"], "HDD")
        self.assertEqual(lin()["type"], "SATA SSD")
        n = lin(name="nvme0n1", path="/dev/nvme0n1", tran="nvme")
        self.assertEqual((n["type"], n["family"]), ("NVMe SSD", "nvme"))
        u = lin(tran="usb", rm=True)
        self.assertEqual((u["family"], u["removable"]), ("usb", True))
        self.assertEqual(lin(type="loop", name="loop0", path="/dev/loop0", tran="")["family"], "virtual")

    def test_linux_hotplug_flag_does_not_make_internal_sata_removable(self):
        self.assertFalse(lin(hotplug=True, rm=True)["removable"])      # SATA stays internal

    def test_linux_collects_child_mounts(self):
        d = lin(mountpoints=[None], children=[{"name": "sdb1", "mountpoints": ["/mnt/data"]}])
        self.assertEqual(d["mounts"], ["/mnt/data"])

    def test_controller_path(self):
        self.assertEqual(controller_path("/dev/nvme0n1"), "/dev/nvme0")
        self.assertEqual(controller_path("/dev/nvme12n3"), "/dev/nvme12")
        self.assertEqual(controller_path("/dev/sda"), "/dev/sda")


# =================================================================== safety
class TestSafetyWindows(unittest.TestCase):
    def setUp(self):
        os.environ["SystemDrive"] = "C:"

    def test_usb_allowed(self):
        self.assertTrue(safety.safety_check(win())[0])

    def test_blocked_cases(self):
        for kw in (dict(IsSystem=True), dict(IsBoot=True), dict(Letters=["C"]), dict(ReadOnly=True),
                   dict(Bus="NVMe"), dict(Bus="SATA"), dict(Bus="RAID")):
            self.assertFalse(safety.safety_check(win(**kw))[0], kw)

    def test_virtual_allowed(self):
        self.assertTrue(safety.safety_check(win(Bus="File Backed Virtual"))[0])


class TestSafetyLinux(unittest.TestCase):
    def setUp(self):
        C.POLICY["allow_internal"] = False

    def tearDown(self):
        C.POLICY["allow_internal"] = False

    def test_system_mounts_blocked(self):
        for m in ("/", "/boot", "/boot/efi", "/home", "[SWAP]"):
            self.assertFalse(safety.safety_check(lin(tran="usb", mountpoints=[m]))[0], m)

    def test_live_medium_blocked(self):
        self.assertFalse(safety.safety_check(lin(tran="usb", mountpoints=["/cdrom"]))[0])
        self.assertFalse(safety.safety_check(lin(tran="usb", mountpoints=["/run/live/medium"]))[0])

    def test_drive_holding_this_tool_blocked(self):
        mount = os.path.dirname(C.BASE_DIR)
        self.assertFalse(safety.safety_check(lin(tran="usb", mountpoints=[mount]))[0])

    def test_readonly_blocked(self):
        self.assertFalse(safety.safety_check(lin(tran="usb", ro=True))[0])

    def test_removable_allowed(self):
        self.assertTrue(safety.safety_check(lin(tran="usb", rm=True))[0])
        self.assertTrue(safety.safety_check(lin(type="loop", name="loop0", path="/dev/loop0", tran=""))[0])

    def test_internal_blocked_by_default_allowed_with_flag(self):
        self.assertFalse(safety.safety_check(lin())[0])
        self.assertFalse(safety.safety_check(lin(name="nvme0n1", path="/dev/nvme0n1", tran="nvme"))[0])
        C.POLICY["allow_internal"] = True
        self.assertTrue(safety.safety_check(lin())[0])
        self.assertFalse(safety.safety_check(lin(mountpoints=["/"]))[0])       # system still blocked

    def test_required_phrase(self):
        self.assertEqual(safety.required_phrase(win()), "ERASE")
        self.assertEqual(safety.required_phrase(lin(tran="usb", rm=True)), "ERASE")
        self.assertEqual(safety.required_phrase(lin()), "ERASE sdb")

    def test_path_guard(self):
        for p in (r"\\.\PhysicalDrive3", "/dev/sda", "/dev/nvme0n1", "/dev/loop2", "/dev/mmcblk0"):
            self.assertTrue(safety.validate_device_path(p), p)
        for p in (r"C:\Windows", "/etc/passwd", "/dev/sda1", "/dev/null", "/", "", "/dev/nvme0n1p1"):
            self.assertFalse(safety.validate_device_path(p), p)

    def test_identity(self):
        self.assertFalse(safety.same_identity(lin(), lin(serial="X")))
        self.assertTrue(safety.same_identity(lin(), lin()))


# =================================================================== capabilities
class TestCapabilities(unittest.TestCase):
    def test_ata_ok(self):
        i = capabilities.parse_hdparm_identify(ATA_OK)
        self.assertTrue(i["present"] and i["security_supported"] and i["enhanced_erase_supported"])
        self.assertFalse(i["security_enabled"] or i["security_locked"] or i["security_frozen"])
        self.assertEqual((i["secure_erase_minutes"], i["enhanced_erase_minutes"]), (2, 4))
        self.assertTrue(i["sanitize_block"] and i["sanitize_crypto"] and i["sanitize_overwrite"])
        self.assertEqual(i["model"], "Samsung SSD 860 EVO 500GB")

    def test_ata_frozen_enabled_locked(self):
        self.assertTrue(capabilities.parse_hdparm_identify(ATA_FROZEN)["security_frozen"])
        e = capabilities.parse_hdparm_identify(ATA_ENABLED)
        self.assertTrue(e["security_enabled"] and not e["security_locked"])
        self.assertTrue(capabilities.parse_hdparm_identify(ATA_LOCKED)["security_locked"])

    def test_ata_without_support(self):
        i = capabilities.parse_hdparm_identify(ATA_NO_SEC)
        self.assertTrue(i["present"])
        self.assertFalse(i["security_supported"] or i["sanitize_block"])

    def test_ata_garbage(self):
        self.assertFalse(capabilities.parse_hdparm_identify("HDIO_DRIVE_CMD failed")["present"])
        self.assertFalse(capabilities.parse_hdparm_identify("")["present"])

    def test_nvme(self):
        i = capabilities.parse_nvme_id_ctrl(NVME_OK)
        self.assertTrue(i["sanitize_crypto"] and i["sanitize_block"] and not i["sanitize_overwrite"])
        self.assertTrue(i["format_supported"] and i["format_crypto"])
        self.assertEqual(i["model"], "Samsung SSD 970 EVO 500GB")
        b = capabilities.parse_nvme_id_ctrl(NVME_BASIC)
        self.assertFalse(b["sanitize_block"] or b["format_crypto"])
        self.assertFalse(capabilities.parse_nvme_id_ctrl("")["present"])

    def test_probe_uses_right_tool(self):
        which = lambda t: "/usr/bin/" + t
        r = Fake((("hdparm", "-I"), (0, ATA_OK)))
        c = capabilities.probe(lin(), r, which)
        self.assertTrue(c["ata"]["security_supported"] and r.ran("hdparm", "-I", "/dev/sdb"))
        r = Fake((("nvme", "id-ctrl"), (0, NVME_OK)))
        c = capabilities.probe(lin(name="nvme0n1", path="/dev/nvme0n1", tran="nvme"), r, which)
        self.assertTrue(c["nvme"]["sanitize_block"] and r.ran("nvme", "id-ctrl", "/dev/nvme0"))

    def test_probe_missing_tools(self):
        c = capabilities.probe(lin(), Fake(), lambda t: None)
        self.assertIn("hdparm not installed", c["errors"])
        self.assertFalse(c["tools"]["hdparm"])


# =================================================================== methods
class TestMethods(unittest.TestCase):
    TOOLS = {"hdparm": True, "nvme": True}

    def caps(self, text=ATA_OK, nvme=False):
        return {"probed": True, "tools": self.TOOLS, "ata": None if nvme else capabilities.parse_hdparm_identify(text),
                "nvme": capabilities.parse_nvme_id_ctrl(text) if nvme else None, "errors": []}

    def by_id(self, rows):
        return {r["id"]: r for r in rows}

    def test_windows_usb(self):
        r = self.by_id(mc.methods_for(win()))
        self.assertEqual(r["overwrite_zero"]["status"], "AVAILABLE")
        self.assertEqual(r["ata_secure_erase"]["status"], "NOT SUPPORTED")

    def test_windows_internal_hardware_is_linux_only(self):
        r = self.by_id(mc.methods_for(win(Bus="NVMe")))
        self.assertEqual(r["nvme_sanitize_block"]["status"], "LINUX ONLY")
        r = self.by_id(mc.methods_for(win(Bus="SATA", Media="SSD")))
        self.assertEqual(r["ata_secure_erase"]["status"], "LINUX ONLY")

    def test_linux_ata_all_available(self):
        r = self.by_id(mc.methods_for(lin(), self.caps()))
        for mid in ("ata_secure_erase", "ata_enhanced_erase", "ata_sanitize_block",
                    "ata_sanitize_crypto", "ata_sanitize_overwrite", "overwrite_zero"):
            self.assertEqual(r[mid]["status"], "AVAILABLE", mid)
        self.assertNotIn("nvme_sanitize_block", r)
        self.assertIn("2 min", r["ata_secure_erase"]["reason"])

    def test_linux_frozen_blocks_secure_erase_only(self):
        r = self.by_id(mc.methods_for(lin(), self.caps(ATA_FROZEN)))
        self.assertEqual(r["ata_secure_erase"]["status"], "BLOCKED")
        self.assertIn("FROZEN", r["ata_secure_erase"]["reason"])
        self.assertEqual(r["ata_sanitize_block"]["status"], "AVAILABLE")

    def test_linux_password_enabled_blocks(self):
        r = self.by_id(mc.methods_for(lin(), self.caps(ATA_ENABLED)))
        self.assertEqual(r["ata_secure_erase"]["status"], "BLOCKED")

    def test_linux_nvme(self):
        d = lin(name="nvme0n1", path="/dev/nvme0n1", tran="nvme")
        r = self.by_id(mc.methods_for(d, self.caps(NVME_OK, nvme=True)))
        self.assertEqual(r["nvme_sanitize_block"]["status"], "AVAILABLE")
        self.assertEqual(r["nvme_format_crypto"]["status"], "AVAILABLE")
        r = self.by_id(mc.methods_for(d, self.caps(NVME_BASIC, nvme=True)))
        self.assertEqual(r["nvme_sanitize_block"]["status"], "NOT SUPPORTED")
        self.assertEqual(r["nvme_format_user"]["status"], "AVAILABLE")

    def test_linux_usb_bridge_without_ata(self):
        c = {"probed": True, "tools": self.TOOLS, "ata": capabilities.parse_hdparm_identify("failed"), "errors": []}
        r = self.by_id(mc.methods_for(lin(tran="usb", rm=True), c))
        self.assertEqual(r["ata_secure_erase"]["status"], "NOT SUPPORTED")
        self.assertEqual(r["overwrite_zero"]["status"], "AVAILABLE")

    def test_linux_tool_missing_is_blocked(self):
        c = {"probed": True, "tools": {"hdparm": False, "nvme": False}, "ata": None, "errors": []}
        self.assertEqual(self.by_id(mc.methods_for(lin(), c))["ata_secure_erase"]["status"], "BLOCKED")

    def test_virtual_only_overwrite(self):
        rows = mc.methods_for(lin(type="loop", name="loop0", path="/dev/loop0", tran=""), {})
        self.assertEqual([r["id"] for r in rows], ["overwrite_zero"])

    def test_recommendation_prefers_hardware_purge(self):
        rows = mc.methods_for(lin(), self.caps())
        self.assertEqual(mc.recommended(rows)["id"], "ata_sanitize_block")
        d = lin(name="nvme0n1", path="/dev/nvme0n1", tran="nvme")
        self.assertEqual(mc.recommended(mc.methods_for(d, self.caps(NVME_OK, nvme=True)))["id"], "nvme_sanitize_block")
        self.assertEqual(mc.recommended(mc.methods_for(win()))["id"], "overwrite_zero")

    def test_recommendation_falls_back_when_hardware_blocked(self):
        c = self.caps(ATA_FROZEN.replace("BLOCK_ERASE_EXT", "x").replace("CRYPTO_SCRAMBLE_EXT", "y")
                      .replace("OVERWRITE_EXT", "z"))
        self.assertEqual(mc.recommended(mc.methods_for(lin(), c))["id"], "overwrite_zero")

    def test_feasibility(self):
        self.assertTrue(mc.job_feasibility(win(), mc.methods_for(win()))[0])
        self.assertFalse(mc.job_feasibility(win(IsSystem=True), mc.methods_for(win(IsSystem=True)))[0])
        self.assertIn("recommended", mc.job_feasibility(win(), mc.methods_for(win()))[1])

    def test_full_only_flag(self):
        r = self.by_id(mc.methods_for(lin(), self.caps()))
        self.assertTrue(r["ata_secure_erase"]["full_only"])
        self.assertFalse(r["overwrite_zero"]["full_only"])


# =================================================================== hardware erase command sequences
NO_SLEEP = lambda s: None
IGNORE = lambda *a: None


class TestHardwareErase(unittest.TestCase):
    def test_ata_secure_erase_sequence(self):
        r = Fake((("hdparm", "-I"), [ATA_OK, ATA_ENABLED, ATA_OK]),
                 (("hdparm", "--user-master"), (0, "ok")))
        res = hw_erase.ata_secure_erase("/dev/sdb", False, r, IGNORE)
        cmds = [" ".join(c) for c in r.calls if c[0] == "hdparm" and c[1] != "-I"]
        self.assertEqual(cmds, [f"hdparm --user-master u --security-set-pass {C.ATA_TEMP_PASSWORD} /dev/sdb",
                                f"hdparm --user-master u --security-erase {C.ATA_TEMP_PASSWORD} /dev/sdb"])
        self.assertTrue(res["ok"])
        self.assertFalse(r.ran("hdparm", "--user-master", "u", "--security-disable"))

    def test_ata_enhanced_flag(self):
        r = Fake((("hdparm", "-I"), [ATA_OK, ATA_ENABLED, ATA_OK]))
        hw_erase.ata_secure_erase("/dev/sdb", True, r, IGNORE)
        self.assertTrue(r.ran("hdparm", "--user-master", "u", "--security-erase-enhanced"))

    def test_ata_refuses_frozen_locked_enabled_unsupported(self):
        for text, word in ((ATA_FROZEN, "FROZEN"), (ATA_LOCKED, "locked"), (ATA_ENABLED, "already enabled"),
                           (ATA_NO_SEC, "Security Feature Set")):
            r = Fake((("hdparm", "-I"), (0, text)))
            with self.assertRaises(hw_erase.EraseError) as cm:
                hw_erase.ata_secure_erase("/dev/sdb", False, r, IGNORE)
            self.assertIn(word, str(cm.exception))
            self.assertFalse(r.ran("hdparm", "--user-master"))        # nothing destructive attempted

    def test_ata_failed_erase_removes_temp_password(self):
        r = Fake((("hdparm", "-I"), [ATA_OK, ATA_ENABLED]),
                 (("hdparm", "--user-master", "u", "--security-erase"), (5, "SG_IO: bad/missing sense data")),
                 (("hdparm", "--user-master", "u", "--security-disable"), (0, "")))
        with self.assertRaises(hw_erase.EraseError) as cm:
            hw_erase.ata_secure_erase("/dev/sdb", False, r, IGNORE)
        self.assertIn("temporary password removed", str(cm.exception))
        self.assertTrue(r.ran("hdparm", "--user-master", "u", "--security-disable"))

    def test_ata_password_never_took_effect(self):
        r = Fake((("hdparm", "-I"), [ATA_OK, ATA_OK]),
                 (("hdparm", "--user-master", "u", "--security-set-pass"), (0, "")))
        with self.assertRaises(hw_erase.EraseError):
            hw_erase.ata_secure_erase("/dev/sdb", False, r, IGNORE)
        self.assertFalse(r.ran("hdparm", "--user-master", "u", "--security-erase"))

    def test_ata_progress_uses_drive_estimate(self):
        seen = []
        r = Fake((("hdparm", "-I"), [ATA_OK, ATA_ENABLED, ATA_OK]), (("hdparm", "--user-master"), (0, "")))
        hw_erase.ata_secure_erase("/dev/sdb", False, r, lambda *a: seen.append(a))
        self.assertTrue(any("drive estimate 2 min" in s[1] for s in seen))

    def test_ata_sanitize_status_parser(self):
        p = hw_erase.parse_ata_sanitize_status
        self.assertEqual(p("State: SD1 Sanitize Operation In Progress\nProgress: 0x4cc6 (29%)"),
                         {"state": "running", "percent": 29})
        self.assertEqual(p("Sanitize Operation Failed")["state"], "failed")
        self.assertEqual(p("Last sanitize operation completed without error")["state"], "idle")
        self.assertEqual(p("SD0 Sanitize Idle")["state"], "idle")

    def test_ata_sanitize_polls_until_done(self):
        r = Fake((("hdparm", "--yes-i-know-what-i-am-doing"), (0, "")),
                 (("hdparm", "--sanitize-status"), ["Sanitize Operation In Progress (10%)",
                                                    "Sanitize Operation In Progress (60%)", "SD0 Sanitize Idle"]))
        seen = []
        res = hw_erase.ata_sanitize("/dev/sdb", "block", r, lambda *a: seen.append(a), NO_SLEEP)
        self.assertTrue(res["ok"] and r.ran("hdparm", "--yes-i-know-what-i-am-doing", "--sanitize-block-erase"))
        self.assertEqual([s[2] for s in seen][:2], [10, 60])

    def test_ata_sanitize_modes_and_failure(self):
        for mode, flag in (("crypto", "--sanitize-crypto-scramble"), ("overwrite", "--sanitize-overwrite")):
            r = Fake()
            hw_erase.ata_sanitize("/dev/sdb", mode, r, IGNORE, NO_SLEEP)
            self.assertTrue(r.ran("hdparm", "--yes-i-know-what-i-am-doing", flag))
        r = Fake((("hdparm", "--sanitize-status"), (0, "Sanitize Operation Failed")))
        with self.assertRaises(hw_erase.EraseError):
            hw_erase.ata_sanitize("/dev/sdb", "block", r, IGNORE, NO_SLEEP)
        with self.assertRaises(hw_erase.EraseError):
            hw_erase.ata_sanitize("/dev/sdb", "block", Fake((("hdparm", "--yes-i-know-what-i-am-doing"), (1, "refused"))), IGNORE, NO_SLEEP)

    def test_nvme_sanitize_log_parser(self):
        p = hw_erase.parse_nvme_sanitize_log
        done = p("Sanitize Progress                     (SPROG) :  65535\nSanitize Status                       (SSTAT) :  0x101")
        self.assertEqual((done["state"], done["global_data_erased"]), ("done", True))
        run = p("(SPROG) :  32768\n(SSTAT) :  0x2")
        self.assertEqual((run["state"], run["percent"]), ("running", 50))
        self.assertEqual(p("(SSTAT) :  0x3")["state"], "failed")
        self.assertEqual(p("(SSTAT) :  0x4")["state"], "done")
        self.assertEqual(p("garbage")["state"], "unknown")

    def test_nvme_sanitize_sequence(self):
        r = Fake((("nvme", "sanitize", "--help"), (0, "  --force  skip confirmation")),
                 (("nvme", "sanitize", "/dev/nvme0"), (0, "")),
                 (("nvme", "sanitize-log"), ["(SPROG) : 100\n(SSTAT) : 0x2", "(SPROG) : 65535\n(SSTAT) : 0x101"]))
        res = hw_erase.nvme_sanitize("/dev/nvme0n1", 2, r, IGNORE, NO_SLEEP)
        start = next(c for c in r.calls if c[:2] == ["nvme", "sanitize"] and "--help" not in c)
        self.assertEqual(start, ["nvme", "sanitize", "/dev/nvme0", "--sanact=2", "--force"])
        self.assertTrue(res["global_data_erased"])

    def test_nvme_sanitize_without_force_flag(self):
        r = Fake((("nvme", "sanitize", "--help"), (0, "no such option here")),
                 (("nvme", "sanitize-log"), (0, "(SSTAT) : 0x1")))
        hw_erase.nvme_sanitize("/dev/nvme0n1", 4, r, IGNORE, NO_SLEEP)
        start = next(c for c in r.calls if c[:2] == ["nvme", "sanitize"] and "--help" not in c and "sanitize-log" not in c)
        self.assertEqual(start, ["nvme", "sanitize", "/dev/nvme0", "--sanact=4"])

    def test_nvme_sanitize_failure(self):
        r = Fake((("nvme", "sanitize-log"), (0, "(SSTAT) : 0x3")))
        with self.assertRaises(hw_erase.EraseError):
            hw_erase.nvme_sanitize("/dev/nvme0n1", 2, r, IGNORE, NO_SLEEP)
        r = Fake((("nvme", "sanitize", "/dev/nvme0"), (1, "Invalid Command Opcode")))
        with self.assertRaises(hw_erase.EraseError):
            hw_erase.nvme_sanitize("/dev/nvme0n1", 2, r, IGNORE, NO_SLEEP)

    def test_nvme_format(self):
        r = Fake((("nvme", "format", "--help"), (0, "--force")))
        hw_erase.nvme_format("/dev/nvme0n1", 2, r, IGNORE)
        self.assertTrue(r.ran("nvme", "format", "/dev/nvme0n1", "--ses=2", "--force"))
        with self.assertRaises(hw_erase.EraseError):
            hw_erase.nvme_format("/dev/nvme0n1", 1, Fake((("nvme", "format", "/dev/nvme0n1"), (1, "fail"))), IGNORE)

    def test_dispatch_and_plan(self):
        rows = {r["id"]: r for r in mc.METHODS}
        d = lin()
        self.assertIn("security-erase-enhanced", " ".join(hw_erase.plan_commands(rows["ata_enhanced_erase"], d)))
        self.assertIn("sanitize-crypto-scramble", " ".join(hw_erase.plan_commands(rows["ata_sanitize_crypto"], d)))
        nv = lin(name="nvme0n1", path="/dev/nvme0n1", tran="nvme")
        self.assertIn("nvme sanitize /dev/nvme0 --sanact=2", hw_erase.plan_commands(rows["nvme_sanitize_block"], nv)[0])
        self.assertIn("--ses=1", hw_erase.plan_commands(rows["nvme_format_user"], nv)[0])
        r = Fake((("hdparm", "--yes"), (0, "")), (("hdparm", "--sanitize-status"), (0, "Idle")))
        self.assertTrue(hw_erase.execute_hardware(rows["ata_sanitize_block"], d, r, IGNORE, NO_SLEEP)["ok"])


# =================================================================== verification
class TestVerification(unittest.TestCase):
    def setUp(self):
        self.f = tempfile.NamedTemporaryFile(delete=False)
        self.f.write(os.urandom(24 * MB))
        self.f.close()
        self.size = 24 * MB

    def tearDown(self):
        os.remove(self.f.name)

    def test_overwrite_then_readback(self):
        self.assertFalse(verification.readback(self.f.name, self.size)["all_zero"])
        engine.write_zeros(self.f.name, self.size, lambda p: None)
        r = verification.readback(self.f.name, self.size)
        self.assertTrue(r["all_zero"] and r["nonzero_bytes"] == 0)

    def test_partial_and_short_read(self):
        engine.write_zeros(self.f.name, 4 * MB, lambda p: None)
        self.assertTrue(verification.readback(self.f.name, 4 * MB)["all_zero"])
        self.assertFalse(verification.readback(self.f.name, self.size)["all_zero"])
        engine.write_zeros(self.f.name, self.size, lambda p: None)
        self.assertFalse(verification.readback(self.f.name, 48 * MB)["all_zero"])

    def test_sample_offsets_are_stable_and_aligned(self):
        offs, block = verification.sample_offsets(self.size)
        self.assertEqual(offs, verification.sample_offsets(self.size)[0])
        self.assertEqual(offs[0], 0)
        self.assertTrue(all(o % 4096 == 0 and o + block <= self.size for o in offs))
        self.assertEqual(offs[-1] + block, self.size)

    def test_sampled_verdicts(self):
        before = verification.fingerprint_samples(self.f.name, self.size)
        self.assertEqual(verification.compare_samples(before, self.f.name)["verdict"], "FAIL")       # untouched
        with open(self.f.name, "r+b") as f:
            f.write(os.urandom(self.size))                                                          # crypto-erase-like
        self.assertEqual(verification.compare_samples(before, self.f.name)["verdict"], "PASS")
        with open(self.f.name, "wb") as f:
            f.write(bytes(self.size))
        blank = verification.fingerprint_samples(self.f.name, self.size)
        self.assertEqual(verification.compare_samples(blank, self.f.name)["verdict"], "INCONCLUSIVE")

    def test_one_surviving_block_fails(self):
        before = verification.fingerprint_samples(self.f.name, self.size)
        keep = before[10]["offset"]
        with open(self.f.name, "r+b") as f:
            old = read_all(self.f.name)[keep:keep + MB]
            f.write(os.urandom(self.size))
            f.seek(keep)
            f.write(old)
        r = verification.compare_samples(before, self.f.name)
        self.assertEqual((r["verdict"], r["survived_blocks"]), ("FAIL", 1))


# =================================================================== fresh state / event log / certificate
class TestFreshState(unittest.TestCase):
    def test_volume(self):
        self.assertTrue(fresh_state.inspect_volume("x", listdir=lambda r: ["System Volume Information"])["factory_fresh"])
        self.assertTrue(fresh_state.inspect_volume("x", listdir=lambda r: [])["factory_fresh"])
        s = fresh_state.inspect_volume("x", listdir=lambda r: ["System Volume Information", "photo.jpg"])
        self.assertEqual((s["factory_fresh"], s["unexpected_entries"]), (False, ["photo.jpg"]))

    def test_unreadable(self):
        def boom(r):
            raise OSError("nope")
        self.assertFalse(fresh_state.inspect_volume("x", listdir=boom)["factory_fresh"])

    def test_blank_drive(self):
        r = Fake((("lsblk",), (0, "sdb disk\n")), (("blkid",), (2, "")))
        s = fresh_state.inspect_blank_drive("/dev/sdb", r)
        self.assertTrue(s["factory_fresh"])
        self.assertIn("no partitions", fresh_state.describe(s))
        r = Fake((("lsblk",), (0, "sdb disk\nsdb1 part\n")), (("blkid",), (0, "/dev/sdb: PTTYPE=\"dos\"")))
        s = fresh_state.inspect_blank_drive("/dev/sdb", r)
        self.assertFalse(s["factory_fresh"])
        self.assertIn("sdb1", s["unexpected_entries"])


class TestEventLogAndCertificate(unittest.TestCase):
    def test_chain(self):
        log = event_log.EventLog()
        log.add("a", "OK", "1")
        log.add("b", "OK", "2")
        self.assertTrue(event_log.chain_is_intact(log.events, log.head))
        log.events[0]["detail"] = "tampered"
        self.assertFalse(event_log.chain_is_intact(log.events, log.head))

    def test_certificate_roundtrip_and_tamper(self):
        log = event_log.EventLog()
        log.add("Start", "INFO", "x")
        m = next(r for r in mc.METHODS if r["id"] == "overwrite_zero")
        cert = certificate.build_certificate(
            cert_id="SC-1", operator="t", drive=win(), method=m, nbytes=1, full=False, seconds=1.0,
            verification={"mode": "none", "verdict": "SKIPPED", "note": "n"}, result="PASS", warnings=["w"],
            errors=[], storage=None, events=log.events, chain_head=log.head)
        body, digest, text = certificate.finalize(cert)
        with tempfile.TemporaryDirectory() as d:
            j = certificate.save_bundle(d, "CERT", body, text, digest)
            self.assertTrue(all(ok for ok, _ in certificate.verify_certificate(j)))
            with open(j) as f:
                data = json.load(f)
            data["result"] = "FAKE"
            with open(j, "w") as f:
                json.dump(data, f)
            self.assertFalse(all(ok for ok, _ in certificate.verify_certificate(j)))


# =================================================================== whole job on fake disks
class JobCase(unittest.TestCase):
    """Fake disk = a file; fake 'new volume' = a folder; backend functions are fakes."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dev = os.path.join(self.tmp.name, "fake_disk.img")
        with open(self.dev, "wb") as f:
            f.write(os.urandom(24 * MB))
        self.vol = os.path.join(self.tmp.name, "volume")
        os.makedirs(self.vol)
        self.d = win()
        self.d.update(path=self.dev, size=24 * MB)
        self.events, self.closed = [], []

    def tearDown(self):
        self.tmp.cleanup()

    def backend(self, **kw):
        a = dict(name="fake", scan=lambda: [self.d], prepare=lambda d: (True, "ready"),
                 create_volume=lambda d: self.vol, close_volume=lambda loc: self.closed.append(loc),
                 root_of=lambda loc: loc + os.sep)
        a.update(kw)
        return Backend(**a)

    def method(self, mid):
        return next(dict(m, status="AVAILABLE", reason="", full_only=m["kind"] != "overwrite")
                    for m in mc.METHODS if m["id"] == mid)

    def job(self, mid="overwrite_zero", nbytes=None, **kw):
        n = nbytes or 24 * MB
        args = dict(backend=self.backend(), strict_path=False, cert_dir=os.path.join(self.tmp.name, "certs"))
        args.update(kw)
        return Job(self.d, self.method(mid), n, n == 24 * MB, "tester", lambda *a: self.events.append(a), **args)

    def cert_path(self):
        return os.path.join(self.vol, "SANITIZATION_CERTIFICATE.json")


class TestJobOverwrite(JobCase):
    def test_success_leaves_certificate_on_drive(self):
        cert = self.job().run()
        self.assertTrue(cert["result"].startswith("PASS"), cert["result"])
        self.assertEqual(cert["errors"], [])
        self.assertEqual(cert["verification"]["after"]["nonzero_bytes"], 0)
        self.assertGreater(cert["verification"]["before"]["nonzero_bytes"], 0)
        self.assertTrue(cert["drive_state_after"]["factory_fresh"])
        self.assertTrue(all(ok for ok, _ in certificate.verify_certificate(self.cert_path())))
        self.assertEqual(self.closed, [self.vol])                       # volume released afterwards

    def test_partial_wipe_is_flagged(self):
        cert = self.job(nbytes=4 * MB).run()
        self.assertTrue(any("PARTIAL" in w for w in cert["warnings"]))
        self.assertGreater(len(read_all(self.dev).strip(b"\x00")), 0)   # rest of disk untouched

    def test_identity_change_aborts_before_any_write(self):
        before = read_all(self.dev)
        be = self.backend(scan=lambda: [dict(self.d, serial="CHANGED")])
        self.assertTrue(self.job(backend=be).run()["result"].startswith("FAILED"))
        self.assertEqual(read_all(self.dev), before)

    def test_system_disk_aborts(self):
        before = read_all(self.dev)
        be = self.backend(scan=lambda: [dict(self.d, is_system=True)])
        self.assertTrue(self.job(backend=be).run()["result"].startswith("FAILED"))
        self.assertEqual(read_all(self.dev), before)

    def test_strict_path_blocks_non_physical_target(self):
        before = read_all(self.dev)
        self.assertTrue(self.job(strict_path=True).run()["result"].startswith("FAILED"))
        self.assertEqual(read_all(self.dev), before)

    def test_prepare_failure_is_reported_and_nothing_written(self):
        before = read_all(self.dev)
        cert = self.job(backend=self.backend(prepare=lambda d: (False, "denied"))).run()
        self.assertTrue(cert["result"].startswith("FAILED"))
        self.assertTrue(any("denied" in e for e in cert["errors"]))
        self.assertEqual(read_all(self.dev), before)

    def test_volume_failure_still_issues_local_certificate(self):
        def bad(d):
            raise RuntimeError("no volume")
        cert = self.job(backend=self.backend(create_volume=bad)).run()
        self.assertIn("NOT saved on the drive", cert["result"])
        self.assertTrue(os.listdir(os.path.join(self.tmp.name, "certs")))

    def test_user_files_on_new_volume_are_flagged(self):
        open(os.path.join(self.vol, "leftover.docx"), "w").close()
        self.assertFalse(self.job().run()["drive_state_after"]["factory_fresh"])

    def test_extra_certificate_folder(self):
        extra = os.path.join(self.tmp.name, "extra")
        self.job(extra_cert_dir=extra).run()
        self.assertTrue(any(f.endswith(".json") for f in os.listdir(extra)))


class TestJobHardwareMethods(JobCase):
    def fake_exec(self, behaviour):
        def run(method, drive, nbytes, emit, backend, sleep):
            if behaviour == "crypto":                               # key destroyed -> data reads as garbage
                with open(drive["path"], "r+b") as f:
                    f.write(os.urandom(drive["size"]))
            elif behaviour == "blockerase":                         # flash blocks erased -> reads as 0xFF
                with open(drive["path"], "r+b") as f:
                    f.write(b"\xff" * drive["size"])
            elif behaviour == "error":
                raise hw_erase.EraseError("drive is FROZEN")
            return {"commands": ["fake-command"], "output": "ok"}
        return run

    def test_hardware_pass(self):
        for how in ("crypto", "blockerase"):
            with self.subTest(how):
                cert = self.job("ata_sanitize_block", executor=self.fake_exec(how)).run()
                self.assertTrue(cert["result"].startswith("PASS (Purge-level"), cert["result"])
                self.assertEqual(cert["verification"]["mode"], "sampled comparison")
                self.assertEqual(cert["verification"]["summary"]["survived_blocks"], 0)
                self.assertEqual(cert["method"]["commands"], ["fake-command"])
                self.assertTrue(any("sampled" in w for w in cert["warnings"]))

    def test_hardware_command_that_did_nothing_is_caught(self):
        cert = self.job("ata_secure_erase", executor=self.fake_exec("noop")).run()
        self.assertTrue(cert["result"].startswith("FAILED"), cert["result"])
        self.assertEqual(cert["verification"]["verdict"], "FAIL")

    def test_hardware_error_is_reported(self):
        cert = self.job("ata_secure_erase", executor=self.fake_exec("error")).run()
        self.assertTrue(cert["result"].startswith("FAILED"))
        self.assertTrue(any("FROZEN" in e for e in cert["errors"]))

    def test_empty_drive_gives_inconclusive_not_pass(self):
        with open(self.dev, "wb") as f:
            f.write(bytes(24 * MB))
        cert = self.job("nvme_sanitize_block", executor=self.fake_exec("blockerase")).run()
        self.assertEqual(cert["verification"]["verdict"], "INCONCLUSIVE")
        self.assertTrue(cert["result"].startswith("COMPLETED"))

    def test_internal_drive_is_left_blank_with_local_certificate(self):
        blank = lambda d: {"readable": True, "entries": [], "unexpected_entries": [], "factory_fresh": True,
                           "blank_drive": True}
        self.d.update(removable=False)
        be = self.backend(create_volume=None, blank_check=blank)
        cert = self.job("nvme_sanitize_crypto", backend=be, executor=self.fake_exec("crypto")).run()
        self.assertIsNone(cert["drive_state_after"]["location"])
        self.assertTrue(cert["drive_state_after"]["factory_fresh"])
        self.assertTrue(os.listdir(os.path.join(self.tmp.name, "certs")))
        self.assertEqual(os.listdir(self.vol), [])                  # nothing created on the drive


class TestJobDryRun(JobCase):
    def test_dry_run_changes_nothing(self):
        before = read_all(self.dev)
        called = []
        be = self.backend(prepare=lambda d: called.append("prepare") or (True, ""),
                          create_volume=lambda d: called.append("volume") or self.vol)
        for mid in ("overwrite_zero", "ata_secure_erase", "nvme_sanitize_block"):
            cert = self.job(mid, backend=be, dry_run=True,
                            executor=lambda *a: called.append("exec")).run()
            self.assertEqual(cert["result"], "DRY RUN - nothing was modified")
            self.assertTrue(cert["dry_run"])
            self.assertTrue(cert["method"]["commands"])
        self.assertEqual(read_all(self.dev), before)
        self.assertEqual(called, [])                                 # never prepared, executed or formatted
        self.assertEqual(os.listdir(self.vol), [])

    def test_dry_run_still_runs_safety_checks(self):
        be = self.backend(scan=lambda: [dict(self.d, is_system=True)])
        self.assertTrue(self.job(backend=be, dry_run=True).run()["result"].startswith("FAILED"))


# =================================================================== start-up checks
class TestBootstrap(unittest.TestCase):
    def _req(self, text):
        f = tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt")
        f.write(text)
        f.close()
        self.addCleanup(os.remove, f.name)
        return f.name

    def test_parse_ignores_comments(self):
        self.assertEqual(bootstrap.parse_requirements(self._req("# c\n\nfoo>=1.0\n  bar  \n")), ["foo>=1.0", "bar"])

    def test_missing_detection(self):
        self.assertEqual(bootstrap.missing_requirements(["definitely-not-installed-pkg>=1"]),
                         ["definitely-not-installed-pkg>=1"])
        self.assertEqual(bootstrap.missing_requirements(["pip"]), [])

    def test_linux_all_tools_present(self):
        ok, lines = bootstrap.run_checks(auto_install=False, platform="linux", need_gui=False,
                                         req_file=self._req("# none\n"), which=lambda t: "/usr/bin/" + t)
        self.assertTrue(ok, lines)
        self.assertTrue(any("hdparm found" in l for l in lines))
        self.assertTrue(any("No third-party packages" in l for l in lines))

    def test_linux_optional_tool_missing_warns_required_fails(self):
        have = lambda t: None if t in ("hdparm", "nvme") else "/usr/bin/" + t
        ok, lines = bootstrap.run_checks(auto_install=False, platform="linux", need_gui=False,
                                         req_file=self._req(""), which=have)
        self.assertTrue(ok)
        self.assertTrue(any(l.startswith("[WARN] hdparm") for l in lines))
        ok, lines = bootstrap.run_checks(auto_install=False, platform="linux", need_gui=False,
                                         req_file=self._req(""), which=lambda t: None if t == "lsblk" else "x")
        self.assertFalse(ok)

    def test_missing_python_package_reported(self):
        ok, lines = bootstrap.run_checks(auto_install=False, platform="linux", need_gui=False,
                                         req_file=self._req("definitely-not-installed-pkg\n"), which=lambda t: "x")
        self.assertFalse(ok)
        self.assertTrue(any("Missing packages" in l for l in lines))

    def test_unsupported_platform(self):
        self.assertFalse(bootstrap.run_checks(auto_install=False, platform="other", need_gui=False)[0])


if __name__ == "__main__":
    unittest.main()
