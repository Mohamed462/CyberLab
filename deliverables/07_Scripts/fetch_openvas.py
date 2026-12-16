#!/usr/bin/env python3
"""Fetch the completed OpenVAS report as raw GMP XML."""
import os, pathlib, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "openvas" / "report_raw.xml"
OUT.parent.mkdir(exist_ok=True)
RID = (ROOT / "data" / "report_id.txt").read_text().strip()
PW = os.environ.get("GVM_PASS", "")
SUDO = os.environ.get("SUDO_PASS", "kali")

cmd = ["gvm-cli", "--gmp-username", "admin", "--gmp-password", PW,
       "socket", "--socketpath", "/run/gvmd/gvmd.sock",
       "-X", f'<get_reports report_id="{RID}" details="1" ignore_pagination="1"/>']
p = subprocess.run(["sudo", "-S", "-u", "_gvm", *cmd], input=SUDO + "\n",
                   text=True, capture_output=True)
xml = p.stdout
if "<get_reports_response" not in xml:
    print("ERROR", p.stderr[:500], xml[:500])
    sys.exit(1)
OUT.write_text(xml, encoding="utf-8")
print("saved", OUT, len(xml) // 1024, "KB")
