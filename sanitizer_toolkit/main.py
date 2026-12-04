"""Secure Data Sanitization Tool - THE ONLY FILE YOU NEED TO RUN.

    py main.py            checks requirements, asks for Administrator permission, opens the window
    py main.py --list     print detected drives (no wipe, no admin needed)
    py main.py --test     run the automated tests (fake disks, nothing real is touched)
    py main.py --noadmin  open the window without elevation (wiping stays disabled)
"""
import ctypes
import os
import sys
import traceback


def pause(msg="Press Enter to close..."):
    try:
        input(msg)
    except Exception:
        pass


def ensure_admin():
    """Re-launch this program elevated (UAC prompt) when it is not already Administrator."""
    from sanitizer.utils import is_admin
    if os.name != "nt" or is_admin() or "--noadmin" in sys.argv:
        return
    args = [os.path.abspath(sys.argv[0])] + sys.argv[1:]
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable,
                                             " ".join(f'"{a}"' for a in args), None, 1)
    if rc <= 32:
        print("Administrator permission was declined. It is required to read and write raw disks.")
        pause()
    sys.exit(0)


def list_drives():
    from sanitizer import config as C
    from sanitizer.identification import scan_drives
    from sanitizer.safety import safety_check
    from sanitizer.utils import human
    print(f"{C.APP} - detected drives\n")
    for d in scan_drives():
        ok, why = safety_check(d)
        print(f"Disk {d['number']:<2} {d['type']:<28} {human(d['size']):>10}  {d['model'][:24]:<24} "
              f"{'ALLOWED' if ok else 'BLOCKED'} - {why}")


def run_tests():
    import unittest
    here = os.path.dirname(os.path.abspath(__file__))
    suite = unittest.defaultTestLoader.discover(os.path.join(here, "tests"))
    unittest.TextTestRunner(verbosity=2).run(suite)


def main():
    if "--test" in sys.argv:
        run_tests()
        return pause()
    if "--list" in sys.argv:
        list_drives()
        return pause()

    ensure_admin()                                   # UAC prompt, restarts elevated
    from sanitizer import bootstrap, config as C
    print(f"=== {C.APP} {C.VERSION} ===\nChecking requirements...")
    ok, report = bootstrap.run_checks()
    print("\n".join(report))
    if not ok:
        print("\nFix the [FAIL] items above and run main.py again.")
        return pause()
    from sanitizer.gui import App
    print("\nStarting window...")
    App(startup_report=report).mainloop()


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception:
        traceback.print_exc()
        pause()
