"""Secure Data Sanitization Tool - THE ONLY FILE YOU NEED TO RUN.

    Windows:  py main.py
    Linux  :  sudo -E python3 main.py        (e.g. from an Ubuntu Live USB - see INSTRUCTIONS.md)

    --cli             console mode instead of the window
    --dry-run         plan and certify everything but change NOTHING on any drive
    --allow-internal  (Linux) allow internal HDD/SSD/NVMe drives as targets - read the warnings first
    --list            print detected drives and whether each is ALLOWED or BLOCKED
    --test            run the automated tests (fake disks, nothing real is touched)
    --noadmin         open the window without elevation (wiping stays disabled)
"""
import ctypes
import os
import sys
import traceback


def pause(msg="Press Enter to close..."):
    try:
        if sys.stdin and sys.stdin.isatty():
            input(msg)
    except Exception:
        pass


def ensure_admin():
    """Windows: relaunch elevated (UAC).  Linux: relaunch through sudo."""
    from sanitizer.utils import is_admin
    if is_admin() or "--noadmin" in sys.argv:
        return
    args = [os.path.abspath(sys.argv[0])] + sys.argv[1:]
    if os.name == "nt":
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable,
                                                 " ".join(f'"{a}"' for a in args), None, 1)
        if rc <= 32:
            print("Administrator permission was declined. It is required to read and write raw disks.")
            pause()
        sys.exit(0)
    print("Root permission is required - restarting with sudo ...")
    os.execvp("sudo", ["sudo", "-E", sys.executable] + args)


def list_drives():
    from sanitizer import config as C
    from sanitizer.backends import get_backend
    from sanitizer.safety import safety_check
    from sanitizer.utils import human
    print(f"{C.APP} - detected drives\n")
    for d in get_backend().scan():
        ok, why = safety_check(d)
        print(f"{d['path']:<22} {d['type']:<28} {human(d['size']):>10}  {d['model'][:24]:<24} "
              f"{'ALLOWED' if ok else 'BLOCKED'} - {why}")


def run_tests():
    import unittest
    here = os.path.dirname(os.path.abspath(__file__))
    suite = unittest.defaultTestLoader.discover(os.path.join(here, "tests"))
    unittest.TextTestRunner(verbosity=2).run(suite)


def main():
    from sanitizer import config as C
    C.POLICY["dry_run"] = "--dry-run" in sys.argv
    C.POLICY["allow_internal"] = "--allow-internal" in sys.argv and C.IS_LINUX
    if "--allow-internal" in sys.argv and not C.IS_LINUX:
        print("--allow-internal only exists in the Linux edition; internal drives stay blocked on Windows.")

    if "--test" in sys.argv:
        run_tests()
        return pause()
    if "--list" in sys.argv:
        list_drives()
        return pause()

    ensure_admin()
    from sanitizer import bootstrap
    cli = "--cli" in sys.argv or (C.IS_LINUX and not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"))
    print(f"=== {C.APP} {C.VERSION} ===\nChecking requirements...")
    ok, report = bootstrap.run_checks(need_gui=not cli)
    print("\n".join(report))
    if not ok:
        print("\nFix the [FAIL] items above and run main.py again.")
        return pause()
    if C.POLICY["allow_internal"]:
        print("\n*** --allow-internal: INTERNAL drives can be selected. They need a typed confirmation. ***")
    if cli:
        from sanitizer import cli as console
        return console.run()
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
