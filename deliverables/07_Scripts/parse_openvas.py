#!/usr/bin/env python3
"""Parse the exported OpenVAS/GMP report XML into data/openvas.json for the dashboard."""
import json, pathlib, re, sys
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
RAW = ROOT / "openvas" / "report_raw.xml"
OUT = ROOT / "data" / "openvas.json"

SEV_MAP = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "log": "log", "none": "log"}


def text(el, path, default=""):
    x = el.find(path)
    return (x.text or "").strip() if x is not None and x.text else default


def parse(path):
    root = ET.parse(path).getroot()
    reports = root.findall(".//report")
    if not reports:
        raise SystemExit("no <report> element")
    # GMP nests the actual report inside a wrapper <report>; pick the one
    # that carries the results and scan timestamps.
    report = next((r for r in reports if r.find("results") is not None), reports[-1])

    scan_start = text(report, "scan_start")
    scan_end = text(report, "scan_end")

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "log": 0}
    rc = report.find("result_count")
    if rc is not None:
        for k in counts:
            v = rc.findtext(k)
            if v and v.strip().isdigit():
                counts[k] = int(v)

    results = []
    seen = set()
    for r in report.findall(".//results/result"):
        name = text(r, "name") or text(r, "nvt/name")
        if not name:
            continue
        nvt = r.find("nvt")
        cves = []
        if nvt is not None:
            for ref in nvt.findall("refs/ref"):
                if ref.get("type", "").lower() == "cve" and ref.get("id"):
                    cves.append(ref.get("id"))
        port_el = r.find("port")
        port = ""
        if port_el is not None:
            port = port_el.text or ""
            if port and "/" not in port:
                port = f"{port}/tcp"
        host = text(r, "host")
        threat_raw = text(r, "threat").lower()
        sev_raw = text(r, "severity")
        cvss = 0.0
        try:
            cvss = float(sev_raw)
        except ValueError:
            cvss = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5, "log": 0.0}.get(threat_raw, 0.0)
        if threat_raw == "log" or cvss == 0.0 and threat_raw in ("", "none"):
            sev = "log"
        elif cvss >= 9.0:
            sev = "critical"
        elif cvss >= 7.0:
            sev = "high"
        elif cvss >= 4.0:
            sev = "medium"
        else:
            sev = "low"
        if threat_raw in SEV_MAP and threat_raw not in ("none", ""):
            sev = SEV_MAP[threat_raw]
        solution = text(r, "solution") or (text(nvt, "solution") if nvt is not None else "")
        summary = text(r, "description") or (text(nvt, "summary") if nvt is not None else "")
        summary = re.sub(r"\s+", " ", summary)[:400]
        solution = re.sub(r"\s+", " ", solution)[:300]
        family = text(nvt, "family") if nvt is not None else ""
        oid = nvt.get("oid", "") if nvt is not None else ""
        # Count every result exactly like OpenVAS does (including the rare
        # duplicate generated for two SMB descriptions), but avoid rendering
        # the same finding twice.
        counts[sev] += 1
        key = (name, tuple(cves), port, host)
        if key in seen:
            continue
        seen.add(key)
        results.append({
            "name": name,
            "cve": ", ".join(cves[:2]),
            "cvss": round(cvss, 1),
            "severity": sev,
            "port": port,
            "host": host,
            "family": family,
            "oid": oid,
            "summary": summary,
            "solution": solution or "تحديث الخدمة إلى إصدار مدعوم وتقييد الوصول للمنفذ.",
        })

    results.sort(key=lambda x: (-x["cvss"], x["name"]))
    if not any(counts.values()):
        for r in results:
            counts[r["severity"]] += 1

    def dur():
        try:
            from datetime import datetime
            fmt = "%Y-%m-%dT%H:%M:%SZ"
            a = datetime.strptime(scan_start, fmt)
            b = datetime.strptime(scan_end, fmt)
            secs = int((b - a).total_seconds())
            return f"{secs // 60} د {secs % 60} ث" if secs >= 60 else f"{secs} ث"
        except Exception:
            return ""

    task = report.find("task")
    data = {
        "available": True,
        "report_id": report.get("id", ""),
        "task": text(task, "name") if task is not None else "CyberLab - Full and Fast",
        "target": "172.28.0.10",
        "scanner": "OpenVAS Default",
        "config": "Full and fast",
        "nvts": 95109,
        "scan_start": scan_start,
        "scan_end": scan_end,
        "duration": dur(),
        "severities": counts,
        "total": sum(counts.values()) if sum(counts.values()) > 0 else len(results),
        "hosts": 1,
        "cvss_max": max([r["cvss"] for r in results], default=10.0),
        "vulns": results,
    }
    OUT.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    print("results:", len(results), "counts:", counts, "duration:", data["duration"])
    for r in results[:12]:
        print(f'  {r["cvss"]:>4} {r["severity"]:<9} {r["port"]:<12} {r["name"][:70]}')
    return data


if __name__ == "__main__":
    parse(pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else RAW)
