#!/usr/bin/env python3
"""Detection-only triage for PingAM CVE-2026-133146.

Never registers an account, never submits a reserved username, never logs in.
Grades version and the top-level-realm self-service registration precondition
separately. See README.md for sources and traps.
"""
import argparse, json, re, ssl, sys, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer  # noqa: F401  (tests import helpers only)

CVE = "CVE-2026-133146"
# Affected ranges from the CVE record (Ping Identity CNA, revised 2026-12-18).
AFFECTED = {
    (7, 0): ((7, 0, 0), (7, 0, 2)),
    (7, 1): ((7, 1, 0), (7, 1, 4)),
    (7, 2): ((7, 2, 0), (7, 2, 2)),
    (7, 3): ((7, 3, 0), (7, 3, 3)),
    (7, 4): ((7, 4, 0), (7, 4, 2)),
    (7, 5): ((7, 5, 0), (7, 5, 3)),
    (8, 0): ((8, 0, 0), (8, 0, 2)),
    (8, 1): ((8, 1, 0), (8, 1, 1)),
}
# First builds outside the affected ranges. The CVE record names NO fixed
# version and Ping's public release notes do not name this fix, so these are
# graded FIXED_INFERRED, never plain FIXED. No public 7.x fixed build is
# confirmed: PingAM 7.5.3 is the latest 7.5 build in Ping's release notes.
# (7.5.4 / 7.5.5 are PingIDM builds for a different advisory.)
INFERRED_FIXED = {(8, 0): (8, 0, 3), (8, 1): (8, 1, 2)}

VER_RE = re.compile(r"\b(\d+)\.(\d+)\.(\d+)\b")

def parse_version(text):
    if text is None:
        return None
    m = VER_RE.search(str(text).strip())
    if not m:
        return None
    return tuple(int(x) for x in m.groups())

def fmt(v):
    return ".".join(str(x) for x in v) if v else None

def grade_version(v):
    """Return (status, note). Status: VULNERABLE / FIXED_INFERRED / UNKNOWN."""
    if v is None:
        return "UNKNOWN", "no version supplied or none could be read"
    train = (v[0], v[1])
    if train in AFFECTED:
        lo, hi = AFFECTED[train]
        if lo <= v <= hi:
            return "VULNERABLE", f"in affected range {fmt(lo)}-{fmt(hi)}"
        if train in INFERRED_FIXED and v >= INFERRED_FIXED[train]:
            return ("FIXED_INFERRED",
                    f"{fmt(v)} is outside the affected range (first such build "
                    f"{fmt(INFERRED_FIXED[train])}); the CVE record names no fixed "
                    "version, so this is inferred from the ranges, not vendor-confirmed")
        # Above the affected range on a 7.x train, e.g. a claimed 7.5.4.
        return ("UNKNOWN",
                f"{fmt(v)} is above the affected range for its train but no public "
                "fixed 7.x PingAM build is confirmed (PingAM 7.5.3 is the latest "
                "7.5 build in Ping's release notes; 7.5.4/7.5.5 are PingIDM builds "
                "for a different advisory). Keep the registration mitigation in "
                "place and confirm with Ping support")
    return ("UNKNOWN",
            f"train {v[0]}.{v[1]} is not in the CVE record's affected ranges; "
            "absence from the list is not a clean bill, confirm with Ping support")

def assess(version_text=None, top_level_registration="unknown",
           pingidm=None, forgeops=None, host=None):
    v = parse_version(version_text)
    status, note = grade_version(v)
    reg = str(top_level_registration).lower()
    if reg not in ("yes", "no", "unknown"):
        reg = "unknown"
    if status == "VULNERABLE":
        if reg == "yes":
            verdict = "VULNERABLE_EXPOSED"
            action = ("Disable self-service registration in the top-level realm now "
                      "(legacy User Self-Service and any journey there that creates "
                      "identities), keep public registration only in a sub-realm, and "
                      "review top-level-realm registration and authentication logs for "
                      "reserved-identity collisions. Updating does not remove an "
                      "account already created.")
        elif reg == "no":
            verdict = "VULNERABLE_NOT_EXPOSED"
            action = ("Affected version, but the stated precondition is absent. This "
                      "is NOT patched: exposing top-level-realm self-service "
                      "registration later re-opens it. Keep registration in a "
                      "sub-realm and follow Ping advisory SECADV202609.")
        else:
            verdict = "VULNERABLE_PRECONDITION_UNKNOWN"
            action = ("Affected version; whether self-service registration is exposed "
                      "in the top-level realm is unconfirmed, so treat as exposed "
                      "until checked. Do not test it by registering an account.")
    elif status == "FIXED_INFERRED":
        verdict = "FIXED_INFERRED"
        action = ("Outside the affected range, inferred fixed only. Confirm against "
                  "Ping advisory SECADV202609, and still review registration logs: "
                  "exploitation was confirmed before disclosure.")
    else:
        verdict = "UNKNOWN"
        action = "Confirm the exact PingAM version and check Ping advisory SECADV202609."
    result = {
        "host": host,
        "cve": CVE,
        "version": fmt(v),
        "version_status": status,
        "top_level_registration": reg,
        "pingidm_user_management": pingidm,
        "forgeops": forgeops,
        "verdict": verdict,
        "note": note,
        "action": action,
        "scope_note": ("Scope per the revised CVE description: default, unhardened "
                       "self-hosted platform deployments of PingAM, including "
                       "deployments where PingIDM is configured for user management "
                       "and ForgeOps deployments. Ping has not said publicly whether "
                       "standalone PingAM without PingIDM is in scope, so this tool "
                       "does not grade that case safe."),
    }
    return result

def read_local_version(path):
    """Read a version string out of a local file (release notes, version dump)."""
    with open(path, "r", errors="replace") as fh:
        text = fh.read()
    # Prefer an explicit PingAM/AM version mention, else first x.y.z.
    m = re.search(r"(?:PingAM|Access Management|\bAM\b)[^\n]{0,40}?(\d+\.\d+\.\d+)", text)
    if m:
        return m.group(1)
    m = VER_RE.search(text)
    return m.group(0) if m else None

def scan_logs(path):
    """Count registration-looking lines for forensic triage. No reserved names
    are guessed; this only surfaces volume for a human to review."""
    hits = []
    pat = re.compile(r"(self[- ]?service|registration|register)", re.I)
    with open(path, "r", errors="replace") as fh:
        for i, line in enumerate(fh, 1):
            if pat.search(line):
                hits.append({"line": i, "text": line.strip()[:300]})
    return hits

def probe_url(url, timeout=10):
    """One plain GET. Markers only; version stays UNKNOWN. Never registers."""
    ctx = ssl._create_unverified_context()
    req = urllib.request.Request(url, headers={"User-Agent": "pingam-scanner (detection-only)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read(65536).decode("utf-8", "replace")
            status = resp.status
            final = resp.geturl()
    except urllib.error.HTTPError as e:
        body = e.read(65536).decode("utf-8", "replace") if e.fp else ""
        status, final = e.code, url
    markers = [m for m in ("PingAM", "ForgeRock", "Ping Identity", "amserver", "XUI")
               if m.lower() in body.lower()]
    return {"url": url, "final_url": final, "http_status": status,
            "markers": markers, "version": None, "verdict": "UNKNOWN",
            "note": ("remote mode never registers an account or submits a username, "
                     "and no verified remote version signal is used, so version and "
                     "realm posture stay UNKNOWN; grade from the server version "
                     "and realm configuration instead")}

def exit_code(results):
    verdicts = [r["verdict"] for r in results]
    if any(v.startswith("VULNERABLE_EXPOSED") or v == "VULNERABLE_PRECONDITION_UNKNOWN"
           for v in verdicts):
        return 1
    if any(v == "UNKNOWN" for v in verdicts):
        return 2
    return 0

def print_result(r):
    print(f"{r.get('host') or '-'}  {r['cve']}  version={r['version'] or 'UNKNOWN'}  "
          f"top_level_registration={r['top_level_registration']}  verdict={r['verdict']}")
    print(f"  note: {r['note']}")
    print(f"  action: {r['action']}")

def main(argv=None):
    p = argparse.ArgumentParser(description=f"Detection-only triage for {CVE} (PingAM).")
    p.add_argument("--version", help="PingAM version, e.g. 8.1.1")
    p.add_argument("--local", metavar="FILE", help="read the version from a local file")
    p.add_argument("--url", help="one plain GET, markers only, version UNKNOWN")
    p.add_argument("--logs", metavar="FILE", help="surface registration-looking log lines")
    p.add_argument("--top-level-registration", choices=["yes", "no", "unknown"],
                   default="unknown",
                   help="is self-service registration exposed in the top-level realm?")
    p.add_argument("--pingidm", action="store_true", default=None,
                   help="PingIDM is configured for user management")
    p.add_argument("--forgeops", action="store_true", default=None,
                   help="ForgeOps deployment")
    p.add_argument("--inventory-json", metavar="FILE",
                   help='JSON list: [{"host": "...", "version": "8.1.1", '
                        '"top_level_registration": "yes", "pingidm": true, "forgeops": false}]')
    p.add_argument("--list", action="store_true", help="print affected ranges and exit")
    p.add_argument("--json", action="store_true", help="machine output")
    args = p.parse_args(argv)

    if args.list:
        rows = [{"train": f"{a}.{b}", "affected": f"{fmt(lo)}-{fmt(hi)}",
                 "first_outside_range": fmt(INFERRED_FIXED.get((a, b)))}
                for (a, b), (lo, hi) in sorted(AFFECTED.items())]
        if args.json:
            print(json.dumps({"cve": CVE, "ranges": rows}, indent=2))
        else:
            for r in rows:
                print(f"PingAM {r['train']}: affected {r['affected']}"
                      + (f", first build outside range {r['first_outside_range']} (inferred fixed)"
                         if r["first_outside_range"] else ", no public fixed build confirmed"))
        return 0

    if args.inventory_json:
        with open(args.inventory_json) as fh:
            items = json.load(fh)
        results = [assess(it.get("version"), it.get("top_level_registration", "unknown"),
                          it.get("pingidm"), it.get("forgeops"), it.get("host"))
                   for it in items]
        if args.json:
            print(json.dumps(results, indent=2))
        else:
            for r in results:
                print_result(r)
        return exit_code(results)

    if args.url:
        r = probe_url(args.url)
        print(json.dumps(r, indent=2) if args.json else
              f"{r['url']}  HTTP {r['http_status']}  markers={r['markers'] or 'none'}  verdict=UNKNOWN\n  note: {r['note']}")
        return 2

    version = args.version
    if args.local:
        version = read_local_version(args.local)
    if version is None and not args.logs:
        p.error("give --version, --local FILE, --url, --inventory-json FILE, or --list")
    results = []
    if version is not None:
        r = assess(version, args.top_level_registration, args.pingidm, args.forgeops)
        results.append(r)
        if not args.json:
            print_result(r)
    log_hits = scan_logs(args.logs) if args.logs else None
    if args.json:
        out = {"results": results}
        if log_hits is not None:
            out["registration_log_lines"] = log_hits
        print(json.dumps(out, indent=2))
    elif log_hits is not None:
        print(f"registration-looking log lines: {len(log_hits)} (review for "
              "reserved-identity collisions; volume alone proves nothing)")
        for h in log_hits[:20]:
            print(f"  line {h['line']}: {h['text']}")
    return exit_code(results) if results else 0

if __name__ == "__main__":
    sys.exit(main())
