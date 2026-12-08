"""Console workflow (no window needed): `python3 main.py --cli`.
Same steps as the window: choose storage space -> drive -> methods -> confirm -> run -> certificate."""
from . import config as C
from .backends import get_backend
from .job import Job
from .method_checker import job_feasibility, methods_for, recommended
from .safety import required_phrase, safety_check
from .utils import human


def _emit(kind, *a):
    if kind == "log":
        print("  " + a[0])
    elif kind == "progress":
        print(f"\r  {a[0]}: {a[1]}%   ", end="", flush=True)
    elif kind == "step" and a[1] in ("ok", "fail"):
        print(f"\n  [step {a[0] + 1}: {C.STEPS[a[0]][3:]} -> {a[1].upper()}]")


def run():
    be = get_backend()
    print(f"=== {C.APP} {C.VERSION} - console mode ===")
    if C.POLICY["dry_run"]:
        print("*** DRY RUN: nothing will be modified ***")
    drives = be.scan()
    print("\n #  Path            Type                         Size       Model                 Status")
    print(" " + "-" * 100)
    eligible = []
    for d in drives:
        ok, why = safety_check(d)
        idx = ""
        if ok:
            eligible.append(d)
            idx = str(len(eligible))
        print(f" {idx:<2} {d['path']:<15} {d['type']:<28} {human(d['size']):<10} {d['model'][:20]:<20}  "
              f"{'ALLOWED' if ok else 'BLOCKED - ' + why}")
    if not eligible:
        return print("\nNo permitted drives found.")
    try:
        d = eligible[int(input("\nSelect drive number: ")) - 1]
    except (ValueError, IndexError):
        return print("Invalid selection.")

    caps = be.probe(d)
    rows = methods_for(d, caps)
    print(f"\n{d['path']}  {d['type']}  {human(d['size'])}  {d['model']}  serial {d['serial'] or 'n/a'}")
    print(f"Mounted: {', '.join(d['letters']) or 'no'}\n\nMethods:")
    for i, r in enumerate(rows, 1):
        print(f" {i}. {r['name']:<40} NIST {r['nist']:<6} {r['status']:<14} {r['reason']}")
    print("\n" + job_feasibility(d, rows)[1])
    rec = recommended(rows)
    pick = input(f"Method number [{rows.index(rec) + 1 if rec else '-'}]: ").strip()
    try:
        m = rows[int(pick) - 1] if pick else rec
    except (ValueError, IndexError):
        m = None
    if not m or m["status"] != "AVAILABLE":
        return print("That method is not available for this drive.")

    if m["kind"] == "overwrite":
        ans = input("Storage space to overwrite - MB or 'full' [256]: ").strip().lower() or "256"
        n = d["size"] if ans == "full" else min(int(ans) * 1048576, d["size"])
        n -= n % d["sector"]
    else:
        n = d["size"]
        print("Hardware methods always sanitize the ENTIRE drive.")
    full = n == d["size"]

    phrase = required_phrase(d)
    print(f"\n!!! {m['name']} will DESTROY {'ALL' if full else 'the first ' + human(n)} data on "
          f"{d['path']} ({d['model']}, {human(d['size'])}) !!!")
    if input(f"Type  {phrase}  to confirm: ").strip() != phrase:
        return print("Aborted.")
    Job(d, m, n, full, input("Operator name [" + C.AUTHORS + "]: ").strip() or C.AUTHORS, _emit,
        backend=be, dry_run=C.POLICY["dry_run"]).run()
    print("\nDone.")
