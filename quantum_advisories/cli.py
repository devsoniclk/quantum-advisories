from __future__ import annotations
import argparse, json, re, sys
from concurrent.futures import ThreadPoolExecutor
from importlib import metadata
from typing import Dict
from . import __version__
from .osv import affects, dedupe, fixed_in, parse, query
from .packages import QUANTUM_PACKAGES

SEV = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}


def read_requirements(path: str) -> Dict[str, str]:
    pins = {}
    for line in open(path):
        m = re.match(r"\s*([A-Za-z0-9_.\-]+)\s*==\s*([^\s;#]+)", line)
        if m:
            pins[m.group(1).lower().replace("_", "-")] = m.group(2)
    return pins


def installed() -> Dict[str, str]:
    out = {}
    for d in metadata.distributions():
        name = (d.metadata.get("Name") or "").lower().replace("_", "-")
        if name:
            out[name] = d.version
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="quantum-advisories", description="Security advisories for the quantum software stack (data: OSV.dev).")
    ap.add_argument("--package", action="append", default=[], help="extra PyPI package to track (repeatable)")
    ap.add_argument("--requirements", help="check pinned versions in a requirements.txt")
    ap.add_argument("--installed", action="store_true", help="check packages installed in this Python environment")
    ap.add_argument("--fail-on", choices=["critical", "high", "moderate", "any", "never"], default="never")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)
    pkgs = list(dict.fromkeys(QUANTUM_PACKAGES + a.package))
    versions = read_requirements(a.requirements) if a.requirements else installed() if a.installed else {}
    with ThreadPoolExecutor(8) as ex:
        results = list(ex.map(lambda p: (p, query(p)), pkgs))
    advs = sorted(dedupe([x for p, d in results for x in parse(p, d)]), key=lambda x: (SEV.get(x.severity, 4), x.package))
    hits = [(x, versions[x.package]) for x in advs if x.package in versions and affects(x, versions[x.package])]
    if a.format == "json":
        print(json.dumps({"packages_checked": len(pkgs), "advisories": [x.__dict__ for x in advs],
                          "affected": [{"id": x.id, "package": x.package, "version": v, "severity": x.severity, "fixed_in": fixed_in(x)} for x, v in hits]}, indent=2))
    else:
        if versions:
            print(f"Your versions: {len(hits)} affected by known advisories\n")
            for x, v in hits:
                fx = ", ".join(fixed_in(x)) or "no fixed release listed"
                print(f"  {x.severity:9} {x.package}=={v}  {x.id} {' '.join(x.cves)}  fix: {fx}\n            {x.summary}")
            print()
        print(f"All advisories across {len(pkgs)} quantum packages: {len(advs)}")
        for x in advs:
            print(f"  {x.severity:9} {x.package:20} {x.id:20} {' '.join(x.cves):15} {x.summary[:64]}")
        print("\nSource: OSV.dev (aggregates GitHub, PyPA and other advisory databases).")
    gate = {"critical": 0, "high": 1, "moderate": 2, "any": 4, "never": -1}[a.fail_on]
    return 1 if any(SEV.get(x.severity, 4) <= gate for x, _ in hits) else 0


if __name__ == "__main__":
    sys.exit(main())
