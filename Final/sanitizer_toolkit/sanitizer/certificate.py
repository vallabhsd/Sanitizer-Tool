"""STEP 9c - Sanitization certificate: build, render, save and verify."""
import json
import os
import platform
from datetime import datetime

from .config import APP, CERT_BASENAME, REFERENCES, VERSION
from .event_log import chain_is_intact
from .utils import human, sha256_bytes, sha256_file


def build_certificate(*, cert_id, operator, drive, method, nbytes, full, seconds, verification, result,
                      warnings, errors, storage, events, chain_head, dry_run=False, commands=None,
                      output=""):
    return {
        "certificate_id": cert_id,
        "issued_at": datetime.now().isoformat(timespec="seconds"),
        "tool": f"{APP} {VERSION}",
        "operator": operator or "not provided",
        "dry_run": dry_run,
        "host": {"name": platform.node(), "os": platform.platform()},
        "device": {"path": drive["path"], "type": drive["type"], "model": drive["model"],
                   "serial": drive["serial"], "size_bytes": drive["size"], "bus": drive["bus"],
                   "platform": drive.get("platform"), "removable": drive.get("removable"),
                   "mounts_before": drive.get("letters", [])},
        "method": {"id": method["id"], "name": method["name"], "nist_level": method["nist"],
                   "kind": method["kind"], "region_bytes": nbytes, "full_device": full,
                   "duration_seconds": round(seconds, 2), "commands": commands or [],
                   "output_tail": output[-1200:]},
        "verification": verification,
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


def _verification_lines(v):
    if not v:
        return ["  Not performed"]
    if v.get("mode") == "full zero read-back":
        b, a = v["before"], v["after"]
        return [f"  Mode                  : full read-back of the overwritten region (every byte must be zero)",
                f"  Pre-wipe sample       : {human(b['bytes_checked'])} read, {b['nonzero_bytes']:,} non-zero bytes",
                f"  Post-wipe read-back   : {human(a['bytes_checked'])} read, {a['nonzero_bytes']:,} non-zero bytes",
                f"  Region SHA-256 (after): {a['region_sha256']}", f"  Verdict               : {v['verdict']}"]
    if v.get("mode") == "sampled comparison":
        s = v["summary"]
        return [f"  Mode                  : sampled comparison ({s['samples']} blocks fingerprinted before and after)",
                f"  Blocks that held data : {s['informative_blocks']}",
                f"  Of those, unchanged   : {s['survived_blocks']}",
                f"  After: all-zero blocks {s['after_blocks_all_zero']}, all-0xFF blocks {s['after_blocks_all_ff']}",
                f"  Verdict               : {v['verdict']}",
                f"  Note                  : {v['note']}"]
    return [f"  {v.get('note', 'Not performed')}"]


def render_text(c, digest):
    L = ["=" * 66, " DATA SANITIZATION CERTIFICATE" + ("  (DRY RUN - NOTHING WAS MODIFIED)" if c["dry_run"] else ""),
         "=" * 66,
         f"Certificate ID : {c['certificate_id']}", f"Issued         : {c['issued_at']}",
         f"Operator       : {c['operator']}", f"Host           : {c['host']['name']} ({c['host']['os']})",
         f"RESULT         : {c['result']}", "", "DEVICE",
         f"  Path / Type  : {c['device']['path']}  /  {c['device']['type']}",
         f"  Model        : {c['device']['model']}", f"  Serial       : {c['device']['serial']}",
         f"  Capacity     : {human(c['device']['size_bytes'])}", "", "METHOD",
         f"  {c['method']['name']}  (NIST {c['method']['nist_level']})",
         f"  Region       : {human(c['method']['region_bytes'])} "
         f"({'full device' if c['method']['full_device'] else 'PARTIAL - demo'})",
         f"  Duration     : {c['method']['duration_seconds']} s"]
    if c["method"]["commands"]:
        L.append("  Commands     :")
        L += [f"     {x}" for x in c["method"]["commands"]]
    L += ["", "VERIFICATION"] + _verification_lines(c["verification"])
    st = c.get("drive_state_after")
    L += ["", "DRIVE STATE AFTER SANITIZATION"]
    if st:
        if st.get("location"):
            L.append(f"  Volume        : {st['location']} ({st['filesystem']}, label {st['label']})")
            L.append(f"  Contents      : {', '.join(st['entries_before_certificate']) or 'empty'} (+ this certificate)")
        else:
            L.append("  Volume        : none - drive left blank (no partition table, no filesystem)")
        L.append(f"  Brand-new state: {'YES' if st['factory_fresh'] else 'NO - see warnings'}")
        L.append(f"  Note          : {st['note']}")
    else:
        L.append("  Not applicable / not performed (see errors).")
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
