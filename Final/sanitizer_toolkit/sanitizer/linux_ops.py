"""Linux system layer: run commands, list drives (lsblk), unmount, refresh, certificate volume.

Every function that runs a command takes `run` (default run_cmd) so tests can inject a fake.
"""
import json
import os
import shutil
import subprocess
import tempfile
import time

from .config import LINUX_SYSTEM_MOUNTS, VOLUME_LABEL

LSBLK_COLUMNS = ("NAME,PATH,TYPE,SIZE,MODEL,SERIAL,TRAN,ROTA,RM,HOTPLUG,RO,LOG-SEC,MOUNTPOINTS",
                 "NAME,PATH,TYPE,SIZE,MODEL,SERIAL,TRAN,ROTA,RM,HOTPLUG,RO,LOG-SEC,MOUNTPOINT",
                 "NAME,TYPE,SIZE,MODEL,SERIAL,TRAN,ROTA,RM,HOTPLUG,RO,MOUNTPOINT")


def run_cmd(cmd, timeout=None, on_tick=None, tick=1.0):
    """Run a command and return (returncode, combined output).
    While it runs, on_tick(elapsed_seconds) is called about once per `tick` seconds."""
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, errors="replace")
    except FileNotFoundError:
        return 127, f"{cmd[0]}: command not found"
    except Exception as e:  # noqa
        return 1, str(e)
    start = time.time()
    while True:
        try:
            out, _ = p.communicate(timeout=tick)
            return p.returncode, out or ""
        except subprocess.TimeoutExpired:
            elapsed = time.time() - start
            if on_tick:
                on_tick(elapsed)
            if timeout and elapsed > timeout:
                p.kill()
                out, _ = p.communicate()
                return 124, (out or "") + "\n[timed out]"


def detect_raw_disks_linux(run=run_cmd):
    """Return lsblk JSON nodes (with children) for real disks and usable loop devices."""
    out = ""
    for cols in LSBLK_COLUMNS:
        rc, out = run(["lsblk", "-J", "-b", "-o", cols])
        if rc == 0 and out.strip().startswith("{"):
            break
    else:
        raise RuntimeError("lsblk failed: " + out[:200])
    nodes = []
    for n in json.loads(out)["blockdevices"]:
        if n.get("type") not in ("disk", "loop") or not int(n.get("size") or 0):
            continue
        if n.get("type") == "loop":
            ro = n.get("ro") in (True, 1, "1", "true")
            mps = n.get("mountpoints") or [n.get("mountpoint")]
            if ro or any(m and m.startswith("/snap") for m in mps):
                continue                      # hide snap / read-only loop clutter
        nodes.append(n)
    return nodes


def unmount_drive(d, run=run_cmd):
    """Unmount everything mounted from this drive. Returns (ok, message)."""
    done = []
    for m in sorted(set(d["mounts"]), key=len, reverse=True):
        if m in LINUX_SYSTEM_MOUNTS:
            return False, f"refusing to unmount system mount {m}"
        rc, out = run(["umount", m])
        if rc != 0:
            return False, f"umount {m} failed: {out.strip()[-150:]}"
        done.append(m)
    return True, ("unmounted: " + ", ".join(done)) if done else "nothing was mounted"


def refresh_partitions(path, run=run_cmd):
    """Ask the kernel to re-read the (now empty) partition table."""
    run(["blockdev", "--rereadpt", path])
    run(["partprobe", path])
    run(["udevadm", "settle"])


def create_cert_volume(path, run=run_cmd, size=None, which=shutil.which):
    """Create ONE partition + filesystem and mount it. Returns the mount point.
    Used only for removable / loop drives so the certificate can be stored on the drive itself."""
    for cmd in (["parted", "-s", path, "mklabel", "msdos"],
                ["parted", "-s", path, "mkpart", "primary", "1MiB", "100%"]):
        rc, out = run(cmd)
        if rc != 0:
            raise RuntimeError(f"{' '.join(cmd)} failed: {out.strip()[-200:]}")
    run(["partprobe", path])
    run(["udevadm", "settle"])
    part = path + ("p1" if path[-1].isdigit() else "1")
    big = size is not None and size > 32 * 1024 ** 3
    if big and which("mkfs.exfat"):
        mkfs = ["mkfs.exfat", "-n", VOLUME_LABEL, part]
    else:
        mkfs = ["mkfs.vfat", "-F", "32", "-n", VOLUME_LABEL, part]
    rc, out = run(mkfs)
    if rc != 0:
        raise RuntimeError(f"{' '.join(mkfs)} failed: {out.strip()[-200:]}")
    mnt = tempfile.mkdtemp(prefix="sanitized_")
    rc, out = run(["mount", part, mnt])
    if rc != 0:
        os.rmdir(mnt)
        raise RuntimeError(f"mount {part} failed: {out.strip()[-200:]}")
    return mnt


def close_cert_volume(mnt, run=run_cmd):
    run(["sync"])
    run(["umount", mnt])
    try:
        os.rmdir(mnt)
    except OSError:
        pass
