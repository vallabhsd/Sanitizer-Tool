"""Platform backends. A backend bundles everything operating-system specific so that job.py,
gui.py and cli.py contain NO platform code:

    scan()            -> list of common drive dicts
    probe(d)          -> capability dict (what the drive supports)
    prepare(d)        -> (ok, message)  make the drive ready to be written (diskpart clean / unmount)
    refresh(d)        -> re-read the partition table after a hardware erase
    create_volume(d)  -> location of a fresh volume for the certificate (removable drives only)
    close_volume(loc) -> unmount it again
    root_of(loc)      -> folder path to write the certificate into
    blank_check(d)    -> brand-new-state check for drives left unpartitioned
    run(cmd, ...)     -> command runner used by hardware erase (Linux)
"""
from . import config as C


class Backend:
    def __init__(self, name, scan, prepare, probe=None, refresh=None, create_volume=None,
                 close_volume=None, root_of=None, blank_check=None, run=None):
        self.name, self.scan, self.prepare = name, scan, prepare
        self.probe = probe or (lambda d: {"probed": False})
        self.refresh = refresh or (lambda d: None)
        self.create_volume = create_volume
        self.close_volume = close_volume or (lambda loc: None)
        self.root_of = root_of or (lambda loc: loc)
        self.blank_check = blank_check
        self.run = run


def windows_backend():
    from .engine import diskpart_clean
    from .identification import scan_drives
    from .volume_setup import create_volume, volume_root
    return Backend("windows", scan=scan_drives,
                   prepare=lambda d: diskpart_clean(d["id"]),
                   create_volume=lambda d: create_volume(d["id"]), root_of=volume_root)


def linux_backend():
    from . import capabilities, linux_ops as L
    from .fresh_state import inspect_blank_drive
    from .identification import identify_linux
    return Backend(
        "linux",
        scan=lambda: [identify_linux(n) for n in L.detect_raw_disks_linux()],
        prepare=L.unmount_drive,
        probe=lambda d: capabilities.probe(d, L.run_cmd),
        refresh=lambda d: L.refresh_partitions(d["path"]),
        create_volume=lambda d: L.create_cert_volume(d["path"], size=d["size"]),
        close_volume=L.close_cert_volume,
        blank_check=lambda d: inspect_blank_drive(d["path"], L.run_cmd),
        run=L.run_cmd)


def get_backend():
    if C.IS_WINDOWS:
        return windows_backend()
    if C.IS_LINUX:
        return linux_backend()
    raise RuntimeError("Unsupported operating system - use Windows or Linux")
