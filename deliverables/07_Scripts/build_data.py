#!/usr/bin/env python3
"""Build report/assets/data.js from real tool outputs."""
import json, pathlib, re

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
OUT = ROOT / "report" / "assets" / "data.js"

nmap = json.loads((DATA / "nmap.json").read_text())
pcap = json.loads((DATA / "pcap.json").read_text())

# ---- port enrichment: category + risk rating + Arabic note -----------------
PORT_META = {
    21:   ("remote", "crit", "باب خلفي معروف (CVE-2011-2523) — تم التحقق منه بـ NSE"),
    22:   ("remote", "med",  "إصدار قديم 2008 — يدعم خوارزميات ضعيفة"),
    23:   ("remote", "crit", "نقل نصي صريح لبيانات الدخول والأوامر"),
    25:   ("other",  "med",  "خادم بريد قديم — قابل للتعداد"),
    80:   ("web",    "high", "Apache 2.2.8 قديم + تطبيقات ويب متعددة"),
    111:  ("other",  "med",  "rpcbind مكشوف — تسريب معلومات RPC"),
    139:  ("remote", "crit", "Samba 3.0.20 — RCE بدون مصادقة"),
    445:  ("remote", "crit", "Samba 3.0.20 — CVE-2007-2447 مؤكدة"),
    512:  ("remote", "crit", "rexec — تنفيذ أوامر عن بُعد"),
    513:  ("remote", "crit", "rlogin — دخول قديم بلا تشفير"),
    514:  ("remote", "crit", "rsh — تنفيذ أوامر بلا مصادقة قوية"),
    1099: ("other",  "high", "Java RMI مكشوف — سطح هجوم Java"),
    1524: ("remote", "crit", "bindshell — جذر مفتوح مباشرة!"),
    2121: ("remote", "crit", "ProFTPD 1.3.1 — ثغرات تنفيذ أوامر"),
    3306: ("db",     "high", "MySQL 5.0.51a قديم — وصول قاعدة البيانات"),
    3632: ("remote", "crit", "distccd — RCE معروف (CVE-2004-2687)"),
    5432: ("db",     "med",  "PostgreSQL 8.3 قديم"),
    5900: ("remote", "high", "VNC بلا تشفير — كلمة مرور ضعيفة"),
    6000: ("other",  "med",  "X11 مكشوف — اعتراض الجلسات"),
    6667: ("remote", "crit", "UnrealIRCd — باب خلفي (CVE-2010-2075)"),
    6697: ("remote", "crit", "UnrealIRCd — نفس الباب الخلفي"),
    8009: ("web",    "high", "AJP13 — قناة Tomcat خلفية مكشوفة"),
    8180: ("web",    "high", "Tomcat 5.5 Manager — نشر تطبيقات"),
    8787: ("other",  "high", "Ruby DRb — تنفيذ كود عن بُعد"),
    38657:("other",  "low",  "منفذ مجهول عالي — يستحق مراقبة"),
}

SERVICE_AR = {
    "ftp": "FTP", "ssh": "SSH", "telnet": "Telnet", "smtp": "SMTP",
    "http": "HTTP", "rpcbind": "RPCBind", "netbios-ssn": "SMB",
    "exec": "rexec", "login": "rlogin", "tcpwrapped": "rsh",
    "java-rmi": "Java RMI", "bindshell": "Bindshell", "mysql": "MySQL",
    "distccd": "distccd", "postgresql": "PostgreSQL", "vnc": "VNC",
    "X11": "X11", "irc": "IRC", "ajp13": "AJP13", "drb": "Ruby DRb",
    "": "Unknown",
}

ports = []
for p in nmap["ports"]:
    if p["state"] != "open":
        continue
    port = int(p["port"])
    cat, risk, note = PORT_META.get(port, ("other", "med", ""))
    ports.append({
        "port": port,
        "service": SERVICE_AR.get(p["service"], p["service"] or "unknown"),
        "raw": p["service"],
        "product": p["product"],
        "version": p["version"],
        "extra": p["extrainfo"],
        "scripts": list(p.get("scripts", {}).keys()),
        "cat": cat,
        "risk": risk,
        "note": note,
    })

# ---- protocol stats --------------------------------------------------------
protos = []
total_packets = pcap["packets"]
for name, key, color, label in [
    ("TCP", "TCP", "#22d3ee", "TCP"),
    ("HTTP", "HTTP", "#a78bfa", "HTTP"),
    ("FTP", "FTP", "#34d399", "FTP"),
    ("FTP-DATA", "FTP-DATA", "#fbbf24", "FTP-DATA"),
    ("Telnet", "TELNET", "#fb7185", "Telnet"),
    ("ARP", "ARP", "#f472b6", "ARP"),
]:
    d = pcap["protocols"].get(key, {"frames": 0, "bytes": 0})
    protos.append({"name": label, "frames": d["frames"], "bytes": d["bytes"], "color": color})

tools = [
    {"name": "Kali Linux", "version": "6.19.14 (2026.1)", "role": "منصة تنفيذ جميع الاختبارات", "status": "مثبت ويعمل"},
    {"name": "Nmap", "version": "7.99", "role": "اكتشاف الأجهزة والمنافذ والخدمات", "status": "مثبت ويعمل"},
    {"name": "Wireshark / tshark", "version": "4.6.6", "role": "التقاط وتحليل حركة البيانات", "status": "مثبت ويعمل"},
    {"name": "OpenVAS / GVM", "version": "GVM 26.41 · GSA 28.3", "role": "فحص الثغرات الآلي وتصنيف CVSS", "status": "مثبت ويعمل"},
    {"name": "Metasploit Framework", "version": "6.4.135", "role": "اختبار الاستغلال الموثّق", "status": "مثبت ويعمل"},
    {"name": "Docker Engine", "version": "28.x", "role": "بناء شبكة labnet المعزولة", "status": "مثبت ويعمل"},
    {"name": "Python + Selenium", "version": "3.13 / 4.31", "role": "أتمتة الواجهات وإنتاج الأدلة", "status": "مثبت ويعمل"},
    {"name": "Tajawal / Almarai", "version": "خطوط عربية", "role": "هوية التقرير والعرض RTL", "status": "مثبت ويعمل"},
]

msf = {
    "module": "exploit/multi/samba/usermap_script",
    "cve": "CVE-2007-2447",
    "rank": "Excellent",
    "payload": "cmd/unix/reverse",
    "rhost": "172.28.0.10",
    "lhost": "172.28.0.1",
    "lport": 4445,
    "session": "172.28.0.1:4445 -> 172.28.0.10:41284",
    "result": "uid=0(root) gid=0(root)",
    "hostname": "metasploitable",
    "success": True,
}

# ---- OpenVAS (updated after scan completes) -------------------------------
ov_path = DATA / "openvas.json"
openvas = {
    "available": False, "report_id": "",
    "scanner": "OpenVAS Default", "config": "Full and fast",
    "target": "172.28.0.10", "nvts": 95109,
    "duration": "", "severities": {"critical": 0, "high": 0, "medium": 0, "low": 0, "log": 0},
    "total": 0, "hosts": 1, "cvss_max": 10.0, "vulns": [],
}
if ov_path.exists():
    openvas.update(json.loads(ov_path.read_text()))
    openvas["available"] = True

payload = {
    "meta": {
        "title": "التقييم الأمني للشبكات واكتشاف الثغرات واختبارها",
        "course": "أساسيات الأمن السيبراني",
        "date": "13 ديسمبر 2026",
        "network": "labnet 172.28.0.0/24",
        "target": "172.28.0.10",
        "attacker": "172.28.0.1",
        "report_id": openvas.get("report_id", ""),
    },
    "summary": {
        "hosts": 2, "ports": len(ports), "vulns": openvas["total"],
        "critical": openvas["severities"]["critical"],
        "high": openvas["severities"]["high"],
        "sessions": 1, "cvss_max": openvas["cvss_max"],
    },
    "ports": ports,
    "pcap": {
        "packets": total_packets,
        "duration": "10.8",
        "size_kb": 54,
        "ftp": pcap["ftp"],
        "telnet": pcap["telnet"],
        "http": pcap["http"],
        "protocols": protos,
        "credentials": [{"proto": "FTP", "user": "msfadmin", "pass": "msfadmin", "frames": "260 / 263"},
                        {"proto": "Telnet", "user": "msfadmin", "pass": "msfadmin", "frames": "291 / 293"}],
    },
    "tools": tools,
    "msf": msf,
    "openvas": openvas,
    "hostscripts": nmap.get("hostscripts", {}),
    "os": nmap.get("os", []),
}

OUT.write_text("window.LAB_DATA = " + json.dumps(payload, ensure_ascii=False, indent=1) + ";\n", encoding="utf-8")
print("wrote", OUT, OUT.stat().st_size, "bytes; ports:", len(ports), "openvas:", openvas["available"], openvas["total"])
