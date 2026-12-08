"""Hardware sanitization commands (Linux: hdparm and nvme-cli).

Each function runs a documented command sequence through `run(cmd, on_tick=None) -> (rc, output)`
so it can be tested with a fake. They return a dict:  {"ok", "commands": [...], "output": "..."}
and raise EraseError on failure. Nothing here is Windows-specific.

ATA Secure Erase notes
    * the drive must NOT be frozen, locked, or already have a password enabled
    * a temporary password (config.ATA_TEMP_PASSWORD) is set, the erase is run, and the erase itself
      clears the password. If anything fails after the password was set, the code tries
      `--security-disable` so the drive is not left locked.
"""
import re
import time

from . import config as C
from .capabilities import parse_hdparm_identify
from .identification import controller_path


class EraseError(Exception):
    pass


def _fmt(seconds):
    m, s = divmod(int(seconds), 60)
    h, m = divmod(m, 60)
    return f"{h}h{m:02d}m{s:02d}s" if h else f"{m}m{s:02d}s"


def _show(cmd):
    return " ".join(cmd)


def _ticker(emit, label, est_minutes=None):
    def tick(elapsed):
        pct = min(99, int(elapsed * 100 / (est_minutes * 60))) if est_minutes else 0
        emit("progress", f"{label} - running {_fmt(elapsed)}" +
             (f" (drive estimate {est_minutes} min)" if est_minutes else ""), pct)
    return tick


# ------------------------------------------------------------------ ATA Secure Erase (hdparm)
def ata_secure_erase(path, enhanced, run, emit):
    pw, cmds, log = C.ATA_TEMP_PASSWORD, [], []

    def do(cmd, **kw):
        cmds.append(_show(cmd))
        rc, out = run(cmd, **kw)
        log.append(out.strip())
        return rc, out

    rc, out = do(["hdparm", "-I", path])
    info = parse_hdparm_identify(out)
    if not info["present"] or not info["security_supported"]:
        raise EraseError("Drive does not report ATA Security Feature Set support")
    if info["security_frozen"]:
        raise EraseError("Drive is FROZEN - suspend/wake the PC or hot-plug the drive, then retry")
    if info["security_locked"] or info["security_enabled"]:
        raise EraseError("ATA security is already enabled/locked on this drive")
    if enhanced and not info["enhanced_erase_supported"]:
        raise EraseError("Drive does not support ENHANCED security erase")
    est = info["enhanced_erase_minutes" if enhanced else "secure_erase_minutes"]

    password_set = False
    try:
        rc, out = do(["hdparm", "--user-master", "u", "--security-set-pass", pw, path])
        if rc != 0:
            raise EraseError("Could not set the temporary ATA password: " + out.strip()[-200:])
        password_set = True
        rc, out = do(["hdparm", "-I", path])
        if not parse_hdparm_identify(out)["security_enabled"]:
            raise EraseError("Temporary password did not take effect (drive security still 'not enabled')")
        flag = "--security-erase-enhanced" if enhanced else "--security-erase"
        rc, out = do(["hdparm", "--user-master", "u", flag, pw, path],
                     on_tick=_ticker(emit, "ATA Enhanced Secure Erase" if enhanced else "ATA Secure Erase", est))
        if rc != 0:
            raise EraseError("security-erase failed: " + out.strip()[-250:])
        password_set = False   # a successful erase removes the password
        rc, out = do(["hdparm", "-I", path])
        if parse_hdparm_identify(out)["security_enabled"]:
            password_set = True
            raise EraseError("Erase reported success but the drive still shows security enabled")
    except EraseError as e:
        if password_set:
            rc, out = do(["hdparm", "--user-master", "u", "--security-disable", pw, path])
            note = "temporary password removed" if rc == 0 else (
                f"WARNING: drive may be left locked. Run: hdparm --user-master u --security-disable {pw} {path}")
            raise EraseError(f"{e} ({note})")
        raise
    return {"ok": True, "commands": cmds, "output": "\n".join(x for x in log if x)[-1500:]}


# ------------------------------------------------------------------ ATA Sanitize (hdparm)
def parse_ata_sanitize_status(text):
    """-> {'state': 'running'|'failed'|'idle', 'percent': int|None}"""
    t = (text or "").lower()
    m = re.search(r"\((\d+)%\)", t)
    pct = int(m.group(1)) if m else None
    if re.search(r"in (progress|process)", t):
        return {"state": "running", "percent": pct}
    if re.search(r"\bfail", t) or "completed with error" in t or (
            "error" in t and "without error" not in t and "no error" not in t):
        return {"state": "failed", "percent": pct}
    return {"state": "idle", "percent": pct}


def ata_sanitize(path, mode, run, emit, sleep=time.sleep, max_hours=48, poll=3):
    flags = {"block": ["--sanitize-block-erase"], "crypto": ["--sanitize-crypto-scramble"],
             "overwrite": ["--sanitize-overwrite", "0"]}
    if mode not in flags:
        raise EraseError("unknown ATA sanitize mode " + mode)
    cmds, log = [], []
    start = ["hdparm", "--yes-i-know-what-i-am-doing", *flags[mode], path]
    cmds.append(_show(start))
    rc, out = run(start)
    log.append(out.strip())
    if rc != 0:
        raise EraseError("ATA sanitize command was rejected: " + out.strip()[-250:])
    t0, waited = time.time(), 0
    while True:
        sleep(poll)
        waited += poll
        status = ["hdparm", "--sanitize-status", path]
        if not cmds or cmds[-1] != _show(status):
            cmds.append(_show(status))
        rc, out = run(status)
        st = parse_ata_sanitize_status(out)
        if st["state"] == "running":
            emit("progress", f"ATA Sanitize ({mode}) - {_fmt(waited)}", st["percent"] or 0)
            if waited > max_hours * 3600:
                raise EraseError("ATA sanitize did not finish within the allowed time")
            continue
        log.append(out.strip())
        if st["state"] == "failed":
            raise EraseError("ATA sanitize reported a failure: " + out.strip()[-250:])
        emit("progress", f"ATA Sanitize ({mode}) finished", 100)
        return {"ok": True, "commands": cmds, "output": "\n".join(x for x in log if x)[-1500:]}


# ------------------------------------------------------------------ NVMe (nvme-cli)
def _supports_flag(run, cmd, flag):
    rc, out = run(cmd + ["--help"])
    return flag in (out or "")


def parse_nvme_sanitize_log(text):
    """-> {'state': 'running'|'failed'|'done'|'never', 'percent': int, 'global_data_erased': bool|None}"""
    m_prog = re.search(r"SPROG\)?\s*:\s*(\d+)", text or "")
    m_stat = re.search(r"SSTAT\)?\s*:\s*(0x[0-9a-fA-F]+|\d+)", text or "")
    sstat = int(m_stat.group(1), 0) if m_stat else None
    pct = int(int(m_prog.group(1)) * 100 / 65536) if m_prog else 0
    if sstat is None:
        return {"state": "unknown", "percent": pct, "global_data_erased": None}
    code = sstat & 0x7
    state = {0: "never", 1: "done", 2: "running", 3: "failed", 4: "done"}.get(code, "unknown")
    return {"state": state, "percent": pct, "global_data_erased": bool(sstat & 0x100)}


def nvme_sanitize(path, action, run, emit, sleep=time.sleep, max_hours=48, poll=3):
    ctrl = controller_path(path)
    names = {2: "Block Erase", 4: "Crypto Erase", 3: "Overwrite"}
    cmd = ["nvme", "sanitize", ctrl, f"--sanact={action}"]
    cmds, log = [], []
    if _supports_flag(run, ["nvme", "sanitize"], "--force"):
        cmd.append("--force")
    cmds.append(_show(cmd))
    rc, out = run(cmd)
    log.append(out.strip())
    if rc != 0:
        raise EraseError("nvme sanitize was rejected: " + out.strip()[-250:])
    waited, last = 0, None
    while True:
        sleep(poll)
        waited += poll
        logcmd = ["nvme", "sanitize-log", ctrl]
        if not cmds or cmds[-1] != _show(logcmd):
            cmds.append(_show(logcmd))
        rc, out = run(logcmd)
        st = parse_nvme_sanitize_log(out)
        last = out
        if st["state"] == "running":
            emit("progress", f"NVMe Sanitize ({names.get(action, action)}) - {_fmt(waited)}", st["percent"])
            if waited > max_hours * 3600:
                raise EraseError("NVMe sanitize did not finish within the allowed time")
            continue
        log.append(out.strip())
        if st["state"] == "failed":
            raise EraseError("NVMe sanitize failed: " + out.strip()[-250:])
        if st["state"] in ("done",):
            emit("progress", "NVMe Sanitize finished", 100)
            res = {"ok": True, "commands": cmds, "output": "\n".join(x for x in log if x)[-1500:],
                   "global_data_erased": st["global_data_erased"]}
            return res
        raise EraseError("Could not read a sanitize status from the drive: " + (out or "").strip()[-200:])


def nvme_format(path, ses, run, emit):
    cmd = ["nvme", "format", path, f"--ses={ses}"]
    if _supports_flag(run, ["nvme", "format"], "--force"):
        cmd.append("--force")
    cmds = [_show(cmd)]
    label = "NVMe Format - " + ("User Data Erase" if ses == 1 else "Crypto Erase")
    rc, out = run(cmd, on_tick=_ticker(emit, label))
    if rc != 0:
        raise EraseError("nvme format failed: " + out.strip()[-250:])
    emit("progress", label + " finished", 100)
    return {"ok": True, "commands": cmds, "output": out.strip()[-1500:]}


# ------------------------------------------------------------------ dispatcher + dry-run planning
def execute_hardware(method, d, run, emit, sleep=time.sleep):
    k, path = method["kind"], d["path"]
    if k == "ata_secure":
        return ata_secure_erase(path, method["enhanced"], run, emit)
    if k == "ata_sanitize":
        return ata_sanitize(path, method["mode"], run, emit, sleep)
    if k == "nvme_sanitize":
        return nvme_sanitize(path, method["action"], run, emit, sleep)
    if k == "nvme_format":
        return nvme_format(path, method["ses"], run, emit)
    raise EraseError("unknown hardware method kind " + k)


def plan_commands(method, d, nbytes=None):
    """The commands a real run WOULD execute (used by --dry-run and shown in the certificate)."""
    k, path, pw = method["kind"], d["path"], C.ATA_TEMP_PASSWORD
    if k == "overwrite":
        return [f"write zeros to the first {nbytes} bytes of {path} (built-in raw writer)"]
    if k == "ata_secure":
        flag = "--security-erase-enhanced" if method["enhanced"] else "--security-erase"
        return [f"hdparm -I {path}", f"hdparm --user-master u --security-set-pass {pw} {path}",
                f"hdparm -I {path}", f"hdparm --user-master u {flag} {pw} {path}", f"hdparm -I {path}"]
    if k == "ata_sanitize":
        flag = {"block": "--sanitize-block-erase", "crypto": "--sanitize-crypto-scramble",
                "overwrite": "--sanitize-overwrite 0"}[method["mode"]]
        return [f"hdparm --yes-i-know-what-i-am-doing {flag} {path}", f"hdparm --sanitize-status {path}  (polled)"]
    if k == "nvme_sanitize":
        c = controller_path(path)
        return [f"nvme sanitize {c} --sanact={method['action']}", f"nvme sanitize-log {c}  (polled)"]
    if k == "nvme_format":
        return [f"nvme format {path} --ses={method['ses']}"]
    return []
