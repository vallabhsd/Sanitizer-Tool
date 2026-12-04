"""Automated tests. Run:  py -m unittest discover -s tests -v
They use temporary FILES as fake disks / fake volumes - no real drive is ever touched."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sanitizer import bootstrap, certificate, engine, event_log, fresh_state, method_checker, safety, verification
from sanitizer.identification import classify, identify
from sanitizer.job import Job


def read_all(path):
    with open(path, "rb") as f:
        return f.read()


def raw(**kw):
    r = {"Number": 1, "Model": "SanDisk Ultra", "Serial": "ABC123", "Size": 8 * 1048576, "Bus": "USB",
         "Style": "MBR", "Sector": 512, "IsSystem": False, "IsBoot": False, "ReadOnly": False,
         "Media": "Unspecified", "Letters": ["E"]}
    r.update(kw)
    return r


def drive(**kw):
    return identify(raw(**kw))


class TestBootstrap(unittest.TestCase):
    def _req(self, text):
        f = tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt")
        f.write(text)
        f.close()
        self.addCleanup(os.remove, f.name)
        return f.name

    def test_parse_ignores_comments(self):
        p = self._req("# comment\n\nfoo>=1.0\n  bar  \n")
        self.assertEqual(bootstrap.parse_requirements(p), ["foo>=1.0", "bar"])

    def test_missing_detection(self):
        self.assertEqual(bootstrap.missing_requirements(["definitely-not-installed-pkg>=1"]),
                         ["definitely-not-installed-pkg>=1"])
        self.assertEqual(bootstrap.missing_requirements(["pip"]), [])

    def test_no_requirements_is_ok(self):
        ok, lines = bootstrap.run_checks(auto_install=False, require_windows=False,
                                         req_file=self._req("# nothing\n"))
        self.assertTrue(any("No third-party packages" in l for l in lines))

    def test_missing_package_reported_without_install(self):
        ok, lines = bootstrap.run_checks(auto_install=False, require_windows=False,
                                         req_file=self._req("definitely-not-installed-pkg\n"))
        self.assertFalse(ok)
        self.assertTrue(any("Missing packages" in l for l in lines))


class TestIdentification(unittest.TestCase):
    def test_types(self):
        self.assertEqual(classify("USB", ""), "USB flash drive / storage")
        self.assertEqual(classify("NVMe", "SSD"), "NVMe SSD")
        self.assertEqual(classify("SATA", "HDD"), "HDD")
        self.assertEqual(classify("SATA", "SSD"), "SATA SSD")
        self.assertIn("Virtual", classify("File Backed Virtual", ""))

    def test_identify_fields(self):
        d = drive()
        self.assertEqual(d["path"], r"\\.\PhysicalDrive1")
        self.assertEqual(d["letters"], ["E"])


class TestSafety(unittest.TestCase):
    def setUp(self):
        os.environ["SystemDrive"] = "C:"

    def test_usb_allowed(self):
        self.assertTrue(safety.safety_check(drive())[0])

    def test_system_boot_blocked(self):
        self.assertFalse(safety.safety_check(drive(IsSystem=True))[0])
        self.assertFalse(safety.safety_check(drive(IsBoot=True))[0])

    def test_windows_drive_letter_blocked(self):
        self.assertFalse(safety.safety_check(drive(Letters=["C"]))[0])

    def test_internal_buses_blocked(self):
        for bus in ("NVMe", "SATA", "RAID"):
            self.assertFalse(safety.safety_check(drive(Bus=bus))[0], bus)

    def test_readonly_blocked(self):
        self.assertFalse(safety.safety_check(drive(ReadOnly=True))[0])

    def test_virtual_allowed(self):
        self.assertTrue(safety.safety_check(drive(Bus="File Backed Virtual"))[0])

    def test_identity_change(self):
        self.assertFalse(safety.same_identity(drive(), drive(Serial="OTHER")))
        self.assertTrue(safety.same_identity(drive(), drive()))

    def test_device_path_guard(self):
        self.assertTrue(safety.validate_device_path(r"\\.\PhysicalDrive3"))
        self.assertFalse(safety.validate_device_path(r"C:\Windows\system32"))
        self.assertFalse(safety.validate_device_path(r"\\.\C:"))
        self.assertFalse(safety.validate_device_path(""))


class TestMethods(unittest.TestCase):
    def test_usb_only_overwrite_available(self):
        rows = method_checker.methods_for(drive())
        avail = [r[0] for r in rows if r[2] == "AVAILABLE"]
        self.assertEqual(len(avail), 2)
        self.assertTrue(all(r[2] == "NOT SUPPORTED" for r in rows if "Overwrite" not in r[0]
                            and "overwrite" not in r[0]))

    def test_nvme_planned(self):
        rows = {r[0]: r[2] for r in method_checker.methods_for(drive(Bus="NVMe", Media="SSD"))}
        self.assertTrue(rows["NVMe Sanitize"].startswith("PLANNED"))
        self.assertEqual(rows["ATA Secure Erase"], "NOT SUPPORTED")

    def test_feasibility_banner(self):
        self.assertTrue(method_checker.job_feasibility(drive())[0])
        self.assertFalse(method_checker.job_feasibility(drive(IsSystem=True))[0])


class TestEngineVerification(unittest.TestCase):
    def setUp(self):
        self.f = tempfile.NamedTemporaryFile(delete=False)
        self.f.write(os.urandom(8 * 1048576))
        self.f.close()

    def tearDown(self):
        os.remove(self.f.name)

    def test_wipe_then_verify(self):
        n = 8 * 1048576
        self.assertFalse(verification.readback(self.f.name, n)["all_zero"])
        engine.write_zeros(self.f.name, n, lambda p: None)
        r = verification.readback(self.f.name, n)
        self.assertTrue(r["all_zero"])
        self.assertEqual(r["nonzero_bytes"], 0)

    def test_partial_wipe_leaves_rest(self):
        engine.write_zeros(self.f.name, 4 * 1048576, lambda p: None)
        self.assertTrue(verification.readback(self.f.name, 4 * 1048576)["all_zero"])
        self.assertFalse(verification.readback(self.f.name, 8 * 1048576)["all_zero"])

    def test_short_read_is_not_pass(self):
        engine.write_zeros(self.f.name, 8 * 1048576, lambda p: None)
        self.assertFalse(verification.readback(self.f.name, 16 * 1048576)["all_zero"])


class TestFreshState(unittest.TestCase):
    def test_only_system_entries_is_fresh(self):
        s = fresh_state.inspect_volume("x", listdir=lambda r: ["System Volume Information"])
        self.assertTrue(s["factory_fresh"])
        self.assertTrue(fresh_state.inspect_volume("x", listdir=lambda r: [])["factory_fresh"])

    def test_user_files_not_fresh(self):
        s = fresh_state.inspect_volume("x", listdir=lambda r: ["System Volume Information", "photo.jpg"])
        self.assertFalse(s["factory_fresh"])
        self.assertEqual(s["unexpected_entries"], ["photo.jpg"])

    def test_unreadable(self):
        def boom(r):
            raise OSError("nope")
        self.assertFalse(fresh_state.inspect_volume("x", listdir=boom)["factory_fresh"])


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
        z = {"bytes_checked": 1, "nonzero_bytes": 0, "all_zero": True, "region_sha256": "00"}
        cert = certificate.build_certificate(
            cert_id="SC-1", operator="t", drive=drive(), nbytes=1, full=False, seconds=1.0, before=z,
            after=z, result="PASS", warnings=["w"], errors=[], storage=None,
            events=log.events, chain_head=log.head)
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


class TestJobEndToEnd(unittest.TestCase):
    """Whole workflow on a fake disk (a file) and a fake 'new volume' (a folder)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dev = os.path.join(self.tmp.name, "fake_disk.img")
        with open(self.dev, "wb") as f:
            f.write(os.urandom(8 * 1048576))
        self.vol = os.path.join(self.tmp.name, "volume")
        os.makedirs(self.vol)
        self.d = drive()
        self.d["path"] = self.dev
        self.events = []

    def tearDown(self):
        self.tmp.cleanup()

    def job(self, **kw):
        args = dict(scan=lambda: [self.d], creator=lambda n: "E", cleaner=lambda n: (True, "ok"),
                    root_of=lambda l: self.vol + os.sep, strict_path=False,
                    cert_dir=os.path.join(self.tmp.name, "certs"))
        args.update(kw)
        return Job(self.d, 8 * 1048576, True, "tester", lambda *a: self.events.append(a), **args)

    def test_success(self):
        cert = self.job().run()
        self.assertTrue(cert["result"].startswith("PASS"))
        self.assertEqual(cert["errors"], [])
        self.assertTrue(cert["drive_state_after"]["factory_fresh"])
        self.assertEqual(cert["verification"]["after"]["nonzero_bytes"], 0)
        self.assertGreater(cert["verification"]["before"]["nonzero_bytes"], 0)
        self.assertTrue(os.path.exists(os.path.join(self.vol, "SANITIZATION_CERTIFICATE.json")))
        self.assertTrue(all(ok for ok, _ in certificate.verify_certificate(
            os.path.join(self.vol, "SANITIZATION_CERTIFICATE.json"))))

    def test_identity_change_aborts_before_any_write(self):
        before = read_all(self.dev)
        cert = self.job(scan=lambda: [dict(self.d, serial="CHANGED")]).run()
        self.assertTrue(cert["result"].startswith("FAILED"))
        self.assertEqual(read_all(self.dev), before)   # nothing was written

    def test_system_disk_aborts(self):
        before = read_all(self.dev)
        cert = self.job(scan=lambda: [dict(self.d, is_system=True)]).run()
        self.assertTrue(cert["result"].startswith("FAILED"))
        self.assertEqual(read_all(self.dev), before)

    def test_strict_path_blocks_non_physical_target(self):
        before = read_all(self.dev)
        cert = self.job(strict_path=True).run()
        self.assertTrue(cert["result"].startswith("FAILED"))
        self.assertEqual(read_all(self.dev), before)

    def test_clean_failure_is_reported(self):
        cert = self.job(cleaner=lambda n: (False, "denied")).run()
        self.assertTrue(cert["result"].startswith("FAILED"))
        self.assertTrue(any("diskpart" in e for e in cert["errors"]))

    def test_volume_failure_still_issues_local_certificate(self):
        def bad(n):
            raise RuntimeError("no volume")
        cert = self.job(creator=bad).run()
        self.assertIn("NOT saved to USB", cert["result"])
        self.assertTrue(os.listdir(os.path.join(self.tmp.name, "certs")))

    def test_user_files_on_new_volume_are_flagged(self):
        open(os.path.join(self.vol, "leftover.docx"), "w").close()
        cert = self.job().run()
        self.assertFalse(cert["drive_state_after"]["factory_fresh"])


if __name__ == "__main__":
    unittest.main()
