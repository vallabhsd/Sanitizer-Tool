"""STEP 8c - Sanitization certificate: build, render, save and verify."""
import json
import os
import platform
from datetime import datetime

from .config import APP, CERT_BASENAME, REFERENCES, VERSION
from .event_log import chain_is_intact
from .utils import human, sha256_bytes, sha256_file


def build_certificate(*, cert_id, operator, drive, nbytes, full, seconds, before, after,
                      result, warnings, errors, storage, events, chain_head):
    return {
        "certificate_id": cert_id,
        "issued_at": datetime.now().isoformat(timespec="seconds"),
        "tool": f"{APP} {VERSION}",
        "operator": operator or "not provided",
        "host": {"name": platform.node(), "os": platform.platform()},
        "device": {"path": drive["path"], "type": drive["type"], "model": drive["model"],
                   "serial": drive["serial"], "size_bytes": drive["size"], "bus": drive["bus"],
                   "drive_letters_before": drive["letters"]},
        "method": {"name": "Zero-fill overwrite (fallback)", "nist_level": "Clear only - not Purge",
                   "region_bytes": nbytes, "full_device": full, "duration_seconds": round(seconds, 2)},
        "verification": {"before": before,
                         "before_note": "Sample of up to the first 64 MB read BEFORE the wipe",
                         "after": after},
        "result": result, "warnings": warnings, "errors": errors,
        "recovery_tool_test": "not performed by this tool in this run",
        "drive_state_after": storage,
        "references": REFERENCES,
        "events": events, "event_chain_head": chain_head,
        "integrity_note": "SHA-256 of this JSON file is stored in the .sha256 file and printed in the .txt copy.",
    }


def finalize(cert):
    """Return (json_bytes, sha256_hex, text_bytes)."""
    body = json.dumps(cert, indent=2, sort_keys=True).encode()
    digest = sha256_bytes(body)
    return body, digest, render_text(cert, digest).encode("utf-8")


def render_text(c, digest):
    v = c["verification"]
    L = ["=" * 66, " DATA SANITIZATION CERTIFICATE", "=" * 66,
         f"Certificate ID : {c['certificate_id']}", f"Issued         : {c['issued_at']}",
         f"Operator       : {c['operator']}", f"Host           : {c['host']['name']} ({c['host']['os']})",
         f"RESULT         : {c['result']}", "", "DEVICE",
         f"  Path / Type  : {c['device']['path']}  /  {c['device']['type']}",
         f"  Model        : {c['device']['model']}", f"  Serial       : {c['device']['serial']}",
         f"  Capacity     : {human(c['device']['size_bytes'])}", "", "METHOD",
         f"  {c['method']['name']}  ({c['method']['nist_level']})",
         f"  Region       : {human(c['method']['region_bytes'])} "
         f"({'full device' if c['method']['full_device'] else 'PARTIAL - demo'})",
         f"  Duration     : {c['method']['duration_seconds']} s", "", "VERIFICATION"]
    if v["before"] and v["after"]:
        L += [f"  Pre-wipe sample       : {human(v['before']['bytes_checked'])} read, "
              f"{v['before']['nonzero_bytes']:,} non-zero bytes",
              f"  Post-wipe read-back   : {human(v['after']['bytes_checked'])} read, "
              f"{v['after']['nonzero_bytes']:,} non-zero bytes",
              f"  Region SHA-256 (after): {v['after']['region_sha256']}"]
    else:
        L.append("  Not performed")
    st = c.get("drive_state_after")
    L += ["", "DRIVE STATE AFTER SANITIZATION"]
    if st:
        L += [f"  Volume        : {st['drive_letter']} ({st['filesystem']}, label {st['label']})",
              f"  Contents      : {', '.join(st['entries_before_certificate']) or 'empty'} "
              f"(+ this certificate)",
              f"  Brand-new state: {'YES - only essential system entries, no user data' if st['factory_fresh'] else 'NO - see warnings'}",
              f"  Note          : {st['note']}"]
    else:
        L.append("  No new volume was created (see errors).")
    L += ["", "ISSUES / WARNINGS"]
    L += [f"  [ERROR] {e}" for e in c["errors"]] or ["  No errors recorded."]
    L += [f"  [WARN]  {w}" for w in c["warnings"]]
    L += ["", "ACTION LOG (hash-chained)"]
    for i, e in enumerate(c["events"], 1):
        L.append(f"  {i:2d}. {e['time']}  {e['step']:<22} {e['status']:<5} {e['detail']}")
    L += ["", "INTEGRITY", f"  SHA-256 of {CERT_BASENAME}.json : {digest}",
          f"  Event chain head                         : {c['event_chain_head']}", "=" * 66]
    return "\n".join(L)


def save_bundle(folder, base_name, body, text, digest):
    """Write <base>.json, <base>.txt and <base>.json.sha256 into folder. Returns the .json path."""
    base = os.path.join(folder, base_name)
    for ext, data in ((".json", body), (".txt", text),
                      (".json.sha256", f"{digest}  {base_name}.json\n".encode())):
        with open(base + ext, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    return base + ".json"


def verify_certificate(json_path):
    """Return a list of (ok, message). Checks the file hash and the action-log hash chain."""
    res = []
    try:
        with open(json_path + ".sha256") as f:
            expected = f.read().split()[0]
        actual = sha256_file(json_path)
        res.append((expected == actual,
                    f"File SHA-256 {'matches' if expected == actual else 'DOES NOT MATCH'} the stored hash\n"
                    f"   expected {expected}\n   actual   {actual}"))
    except FileNotFoundError:
        res.append((False, "Sidecar .sha256 file not found next to the certificate"))
    try:
        with open(json_path, encoding="utf-8") as f:
            cert = json.load(f)
        ok = chain_is_intact(cert["events"], cert["event_chain_head"])
        res.append((ok, f"Action-log hash chain {'is intact' if ok else 'is BROKEN (events altered)'}"))
    except Exception as e:  # noqa
        res.append((False, "Could not read certificate: " + str(e)))
    return res
