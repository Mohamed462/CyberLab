#!/usr/bin/env python3
"""Organize final course deliverables into deliverables/ and build a ZIP."""
import pathlib, shutil, zipfile, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
D = ROOT / "deliverables"
if D.exists():
    shutil.rmtree(D)
D.mkdir()

def copy(src, dst):
    src = ROOT / src
    dst = D / dst
    if not src.exists():
        print("missing:", src)
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.is_dir():
        shutil.copytree(src, dst)
    else:
        shutil.copy2(src, dst)
    print("ok:", dst.relative_to(D))

# 01 Nmap
for f in ["scans/nmap_full.nmap", "scans/nmap_full.xml", "scans/nmap_full.gnmap",
          "scans/nse_vsftpd.txt", "scans/Nmap_Report.pdf", "scans/Nmap_Report.html",
          "logs/nmap_full.log", "evidence/nmap_terminal.png"]:
    copy(f, "01_Nmap/" + pathlib.Path(f).name)
copy("data/nmap.json", "01_Nmap/nmap.json")

# 02 Wireshark
for f in ["pcap/lab_traffic.pcap", "pcap/Wireshark_Report.pdf", "pcap/Wireshark_Report.html",
          "data/pcap.json", "evidence/wireshark_main.png",
          "evidence/wireshark_follow.png", "evidence/wireshark_ftp_pass.png"]:
    copy(f, "02_Wireshark/" + pathlib.Path(f).name)

# 03 OpenVAS
for f in ["openvas/report_raw.xml", "openvas/OpenVAS_Report.pdf", "openvas/OpenVAS_Report.html",
          "openvas/results.csv", "data/openvas.json", "evidence/gsa_reports.png",
          "evidence/gsa_report_detail.png", "evidence/gsa_tasks_done.png"]:
    copy(f, "03_OpenVAS/" + pathlib.Path(f).name)

# 04 Metasploit
for f in ["logs/Metasploit_Report.pdf", "logs/Metasploit_Report.html",
          "logs/msf_samba.log", "logs/msf_samba_clean.log", "logs/msf_tmux_pane.txt",
          "logs/msf_vsftpd2.log", "evidence/msf_terminal.png"]:
    copy(f, "04_Metasploit/" + pathlib.Path(f).name)

# 05 final report
copy("report/CyberLab_Report.pdf", "05_Final_Report/CyberLab_Report.pdf")
copy("report/index.html", "05_Final_Report/interactive/index.html")
copy("report/assets", "05_Final_Report/interactive/assets")

# 06 presentation
copy("presentation/CyberLab_Presentation.pptx", "06_Presentation/CyberLab_Presentation.pptx")
copy("presentation/speaker_notes.md", "06_Presentation/speaker_notes.md")
copy("presentation/slides.html", "06_Presentation/slides.html")
copy("presentation/png", "06_Presentation/png")

# 07 reproducible scripts
for f in ["scripts/make_pdf.py", "scripts/make_openvas_report.py", "scripts/make_stage_reports.py",
          "scripts/make_slides.py", "scripts/make_pptx.py", "scripts/parse_openvas.py",
          "scripts/build_data.py", "scripts/fetch_openvas.py", "scripts/package.py",
          "scripts/graphics.py", "scripts/make_terminal_shots.py", "scripts/msf_samba.rc",
          "scripts/msf_samba_clean.rc"]:
    copy(f, "07_Scripts/" + pathlib.Path(f).name)

# 08 live demo platform (source only: no generated runs, caches or swap files)
copy("start_live_demo.sh", "08_Live_Platform/start_live_demo.sh")
copy("LIVE_DEMO.md", "08_Live_Platform/LIVE_DEMO.md")
copy("platform/server.py", "08_Live_Platform/platform/server.py")
copy("platform/README.md", "08_Live_Platform/platform/README.md")
for sub in ["templates", "static"]:
    src = ROOT / "platform" / sub
    if src.exists():
        shutil.copytree(src, D / "08_Live_Platform" / "platform" / sub)
        print("ok:", (D / "08_Live_Platform" / "platform" / sub).relative_to(D))

# readme
copy("README.md", "README.md")

# ZIP
zpath = ROOT / "CyberLab_Deliverables.zip"
with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
    for p in sorted(D.rglob("*")):
        if p.is_file():
            z.write(p, p.relative_to(D.parent))
print("zip:", zpath, zpath.stat().st_size // (1024 * 1024), "MB")
