#!/usr/bin/env python3
"""Build an Arabic RTL OpenVAS findings report (HTML + PDF) from real parsed data."""
import json, pathlib, html, base64, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "openvas"
OUT.mkdir(exist_ok=True)

data = json.loads((ROOT / "data" / "openvas.json").read_text())
sev = data["severities"]
vulns = data.get("vulns", [])
esc = lambda s: html.escape(str(s or ""))

SEV_AR = {"critical": "حرجة", "high": "عالية", "medium": "متوسطة", "low": "منخفضة", "log": "معلوماتية"}
SEV_EN = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "log": "Log"}
COL = {"critical": "#fb7185", "high": "#fb923c", "medium": "#fbbf24", "low": "#34d399", "log": "#60a5fa"}
total = data.get("total") or sum(sev.values())

rows = []
for i, v in enumerate(sorted(vulns, key=lambda x: -x.get("cvss", 0)), 1):
    s = v.get("severity", "medium")
    rows.append(f"""<tr>
      <td class="num">{i}</td>
      <td><div class="vname">{esc(v.get('name'))}</div></td>
      <td><span class="pill" style="--c:{COL.get(s,'#fbbf24')}">{SEV_AR.get(s,s)}</span></td>
      <td class="num cvss" style="color:{COL.get(s,'#fbbf24')}">{v.get('cvss',0):.1f}</td>
      <td class="mono">{esc(v.get('cve') or '—')}</td>
      <td class="mono">{esc(v.get('port') or '—')}</td>
      <td class="muted">{esc((v.get('solution') or '')[:220])}</td>
    </tr>""")
if not rows:
    rows = ['<tr><td colspan="7" class="muted" style="text-align:center;padding:40px">لا توجد نتائج.</td></tr>']

sev_cards = "".join(
    f'<div class="sc" style="--c:{COL[k]}"><span>{SEV_AR[k]}</span><b>{sev.get(k,0)}</b><small>CVSS {"9.0–10.0" if k=="critical" else "7.0–8.9" if k=="high" else "4.0–6.9" if k=="medium" else "0.1–3.9" if k=="low" else "0.0"}</small></div>'
    for k in ["critical", "high", "medium", "low", "log"]
)

legend = "".join(
    f'<div class="lg"><i style="background:{COL[k]}"></i><span>{SEV_AR[k]}</span><b>{sev.get(k,0)}</b></div>'
    for k in ["critical", "high", "medium", "low", "log"] if sev.get(k, 0)
)

HTML = f"""<!DOCTYPE html><html dir="rtl" lang="ar"><head><meta charset="utf-8">
<title>تقرير OpenVAS — CyberLab</title>
<style>
@font-face{{font-family:'Tajawal';src:url('file:///home/kali/.local/share/fonts/Tajawal-Regular.ttf')}}
@font-face{{font-family:'Tajawal';font-weight:700;src:url('file:///home/kali/.local/share/fonts/Tajawal-Bold.ttf')}}
@font-face{{font-family:'Tajawal';font-weight:800;src:url('file:///home/kali/.local/share/fonts/Tajawal-ExtraBold.ttf')}}
*{{box-sizing:border-box;margin:0;padding:0}}
@page{{size:A4 landscape;margin:9mm}}
body{{font-family:'Tajawal',sans-serif;background:#05070f;color:#e8eefc;padding:22px}}
.mono{{font-family:'DejaVu Sans Mono',monospace}}
.hd{{display:flex;justify-content:space-between;align-items:flex-start;border-bottom:1px solid #1e293b;padding-bottom:22px;margin-bottom:26px}}
.brand{{display:flex;align-items:center;gap:12px;font-weight:800;font-size:22px}}
.mark{{width:40px;height:40px;border-radius:12px;background:linear-gradient(135deg,#22d3ee,#a78bfa);display:grid;place-items:center;color:#04111c;font-size:20px}}
h1{{font-size:27px;font-weight:800;margin-top:8px}}
.sub{{color:#94a3b8;font-size:14px;margin-top:6px}}
.case{{display:inline-flex;align-items:center;gap:8px;margin-top:8px;padding:4px 11px;border-radius:8px;border:1px solid rgba(251,191,36,.3);background:rgba(251,191,36,.07);color:#fde68a;font-family:'DejaVu Sans Mono',monospace;font-size:11px;font-weight:700;direction:ltr;unicode-bidi:isolate}}
.meta{{text-align:left;font-size:11px;color:#94a3b8;line-height:1.8;min-width:360px}}
.meta .rid{{direction:ltr;unicode-bidi:isolate;font-size:10px;white-space:nowrap}}
.meta b{{color:#e2e8f0}}
.grid{{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-bottom:22px}}
.sc{{border:1px solid color-mix(in srgb,var(--c) 40%,transparent);background:color-mix(in srgb,var(--c) 10%,#0b1222);border-radius:12px;padding:14px 16px;position:relative;overflow:hidden}}
.sc::before{{content:'';position:absolute;top:0;right:0;bottom:0;width:3px;background:var(--c)}}
.sc span{{font-size:12px;color:#94a3b8}} .sc b{{display:block;font-size:30px;font-weight:800;line-height:1.2}} .sc small{{font-size:10px;color:#64748b}}
.summary{{display:flex;gap:26px;align-items:center;background:#0b1222;border:1px solid #1e293b;border-radius:14px;padding:18px 22px;margin-bottom:22px}}
.summary .big{{font-size:44px;font-weight:800;line-height:1}}
.summary .lbl{{font-size:12px;color:#94a3b8}}
.legend{{display:flex;gap:20px;margin-right:auto;flex-wrap:wrap}}
.lg{{display:flex;align-items:center;gap:7px;font-size:12px;color:#cbd5e1}}
.lg i{{width:10px;height:10px;border-radius:3px}} .lg b{{font-family:'DejaVu Sans Mono',monospace}}
table{{width:100%;border-collapse:collapse;background:#0b1222;border:1px solid #1e293b;border-radius:12px;overflow:hidden}}
thead th{{background:#0f1a2e;color:#94a3b8;font-size:9.5px;text-align:right;padding:7px 8px;border-bottom:1px solid #1e293b;letter-spacing:.3px}}
tbody td{{padding:6px 8px;border-bottom:1px solid #131e33;font-size:9.5px;vertical-align:top;line-height:1.55}}
tbody tr:nth-child(even){{background:#0a1020}}
.num{{text-align:center;width:34px;color:#64748b}}
.vname{{font-size:10px;color:#e2e8f0;font-weight:600;line-height:1.45}}
.cvss{{font-weight:800;font-size:14px;width:52px}}
.pill{{display:inline-block;padding:2px 8px;border-radius:99px;font-size:10px;font-weight:700;color:var(--c);border:1px solid color-mix(in srgb,var(--c) 40%,transparent);background:color-mix(in srgb,var(--c) 10%,transparent);white-space:nowrap}}
td.mono{{font-size:8.5px;color:#67e8f9;white-space:nowrap;direction:ltr;unicode-bidi:isolate}}
.muted{{color:#94a3b8;line-height:1.55;font-size:8.5px}}
.ft{{margin-top:22px;color:#475569;font-size:10.5px;display:flex;justify-content:space-between}}
</style></head><body>
<div class="hd">
  <div>
    <div class="brand"><span class="mark">◈</span> CyberLab · Greenbone OpenVAS</div>
    <h1>تقرير فحص الثغرات الأمنية</h1>
    <div class="sub">هدف Metasploitable 2 داخل شبكة معملية معزولة — نتائج حقيقية من GVM {esc(data.get('scanner'))}</div>
    <div class="case">Case 1 — Legacy File Server · FTP · SMB/Samba · Telnet</div>
  </div>
  <div class="meta">
    <div>التقرير: <b class="mono rid">{esc(data.get('report_id'))}</b></div>
    <div>الهدف: <b class="mono">172.28.0.10</b></div>
    <div>الإعداد: <b>{esc(data.get('config'))}</b></div>
    <div>المدة: <b>{esc(data.get('duration') or '—')}</b></div>
    <div>التاريخ: <b>13 ديسمبر 2026</b></div>
  </div>
</div>
<div class="grid">{sev_cards}</div>
<div class="summary">
  <div><div class="big">{total}</div><div class="lbl">إجمالي النتائج</div></div>
  <div><div class="big" style="color:#fb7185">{data.get('cvss_max',0):.1f}</div><div class="lbl">أعلى CVSS</div></div>
  <div><div class="big">95,109</div><div class="lbl">فحص NVT مستخدم</div></div>
  <div class="legend">{legend}</div>
</div>
<table>
  <colgroup><col style="width:3%"><col style="width:22%"><col style="width:8%"><col style="width:6%"><col style="width:12%"><col style="width:8%"><col style="width:41%"></colgroup>
  <thead><tr><th>#</th><th>الثغرة</th><th>التصنيف</th><th>CVSS</th><th>CVE</th><th>المنفذ</th><th>الحل المقترح</th></tr></thead>
  <tbody>{''.join(rows)}</tbody>
</table>
<div class="ft"><span>CyberLab — مقرر أساسيات الأمن السيبراني</span><span>الفحص داخل شبكة معملية معزولة · 172.28.0.0/24</span></div>
</body></html>"""

(OUT / "OpenVAS_Report.html").write_text(HTML, encoding="utf-8")
print("html written", (OUT / "OpenVAS_Report.html").stat().st_size // 1024, "KB")

# CSV export
import csv
with (OUT / "results.csv").open("w", newline="", encoding="utf-8-sig") as f:
    w = csv.writer(f)
    w.writerow(["CVSS", "Severity", "Name", "CVE", "Port", "Host", "Family", "Solution"])
    for v in sorted(vulns, key=lambda x: -x.get("cvss", 0)):
        w.writerow([v.get("cvss"), v.get("severity"), v.get("name"), v.get("cve"), v.get("port"),
                    v.get("host"), v.get("family"), (v.get("solution") or "").replace("\n", " ")])
print("csv written")

# PDF via Chromium
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
opts = Options(); opts.binary_location = "/usr/bin/chromium"
for a in ["--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars", "--window-size=1500,2000"]:
    opts.add_argument(a)
d = webdriver.Chrome(service=Service("/usr/bin/chromedriver"), options=opts)
d.get(f"file://{OUT}/OpenVAS_Report.html")
time.sleep(2)
res = d.execute_cdp_cmd("Page.printToPDF", {"printBackground": True, "preferCSSPageSize": True, "displayHeaderFooter": False})
(OUT / "OpenVAS_Report.pdf").write_bytes(base64.b64decode(res["data"]))
print("pdf written", (OUT / "OpenVAS_Report.pdf").stat().st_size // 1024, "KB")
d.quit()
