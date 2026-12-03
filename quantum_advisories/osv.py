from __future__ import annotations
import json, re, urllib.request
from dataclasses import dataclass, field
from typing import List, Optional

OSV_URL = "https://api.osv.dev/v1/query"


@dataclass
class Advisory:
    id: str
    package: str
    summary: str
    aliases: List[str] = field(default_factory=list)
    severity: str = "UNKNOWN"
    ranges: List[List[dict]] = field(default_factory=list)  # list of event lists
    versions: List[str] = field(default_factory=list)       # explicit affected versions, if any

    @property
    def cves(self):
        return [a for a in self.aliases if a.startswith("CVE-")]


def query(package: str, ecosystem: str = "PyPI", timeout: float = 20.0) -> dict:
    body = json.dumps({"package": {"name": package, "ecosystem": ecosystem}}).encode()
    req = urllib.request.Request(OSV_URL, data=body, headers={"Content-Type": "application/json", "User-Agent": "quantum-advisories"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def parse(package: str, data: dict) -> List[Advisory]:
    out = []
    for v in data.get("vulns", []) or []:
        sev = (v.get("database_specific") or {}).get("severity") or "UNKNOWN"
        ranges, versions = [], []
        for aff in v.get("affected", []) or []:
            if (aff.get("package") or {}).get("name", package).lower() != package.lower():
                continue
            versions += aff.get("versions", []) or []
            for rg in aff.get("ranges", []) or []:
                if rg.get("type") == "ECOSYSTEM":
                    ranges.append(rg.get("events", []))
        out.append(Advisory(v.get("id", "?"), package, (v.get("summary") or v.get("details") or "")[:160].strip(),
                            v.get("aliases", []) or [], str(sev).upper(), ranges, versions))
    return out


_PRE = {"a": -3, "b": -2, "rc": -1}


def vkey(v: str):
    """Comparable key for common PEP 440 versions (release + optional a/b/rc/post/dev)."""
    v = v.strip().lower().lstrip("v")
    m = re.match(r"^(\d+(?:\.\d+)*)(?:\.?(a|b|rc)(\d+))?(?:\.?post(\d+))?(?:\.?dev(\d+))?", v)
    if not m:
        return ((0,), 0, 0, 0, 0)
    rel = tuple(int(x) for x in m.group(1).split("."))
    rel = rel + (0,) * (6 - len(rel))
    if m.group(2):
        pre = (_PRE[m.group(2)], int(m.group(3)))
    elif m.group(5) is not None and not m.group(4):
        pre = (-4, 0)  # X.devN sorts before X.aN (PEP 440)
    else:
        pre = (0, 0)
    post = int(m.group(4)) if m.group(4) else -1
    dev = int(m.group(5)) if m.group(5) is not None else 10 ** 9
    return (rel, pre, post, dev)


def affects(adv: Advisory, version: str) -> bool:
    if version in adv.versions:
        return True
    k = vkey(version)
    for events in adv.ranges:
        introduced, fixed, last = None, None, None
        for e in events:
            if "introduced" in e:
                if introduced is not None and _in(k, introduced, fixed, last):
                    return True
                introduced, fixed, last = e["introduced"], None, None
            elif "fixed" in e:
                fixed = e["fixed"]
            elif "last_affected" in e:
                last = e["last_affected"]
        if introduced is not None and _in(k, introduced, fixed, last):
            return True
    return False


def _in(k, introduced: str, fixed: Optional[str], last: Optional[str]) -> bool:
    lo = vkey("0") if introduced == "0" else vkey(introduced)
    if k < lo:
        return False
    if fixed is not None:
        return k < vkey(fixed)
    if last is not None:
        return k <= vkey(last)
    return True


def fixed_in(adv: Advisory) -> List[str]:
    return sorted({e["fixed"] for ev in adv.ranges for e in ev if "fixed" in e}, key=vkey)


def dedupe(advs: List[Advisory]) -> List[Advisory]:
    """Merge records for the same issue (GHSA / PYSEC / CVE aliases), keeping the best severity."""
    order = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    groups: List[Advisory] = []
    keys: List[set] = []
    for a in advs:
        ks = {a.id, *a.aliases}
        for i, g in enumerate(groups):
            if g.package == a.package and keys[i] & ks:
                keys[i] |= ks
                if order.get(a.severity, 4) < order.get(g.severity, 4):
                    g.severity = a.severity
                g.aliases = sorted(set(g.aliases) | ks - {g.id})
                g.ranges += [r for r in a.ranges if r not in g.ranges]
                g.versions = sorted(set(g.versions) | set(a.versions))
                break
        else:
            groups.append(a); keys.append(ks)
    return groups
