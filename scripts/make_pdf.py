#!/usr/bin/env python3
"""Render the interactive Arabic report to a print-quality PDF via Chromium CDP."""
import base64, pathlib, time
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "report" / "CyberLab_Report.pdf"

opts = Options()
opts.binary_location = "/usr/bin/chromium"
for a in ["--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
          "--force-device-scale-factor=1", "--window-size=1600,1200", "--allow-file-access-from-files"]:
    opts.add_argument(a)
d = webdriver.Chrome(service=Service("/usr/bin/chromedriver"), options=opts)
d.set_window_size(1600, 1200)
d.get(f"file://{ROOT}/report/index.html")
time.sleep(4)

# Freeze animations, fill counters, open all vulnerabilities so the PDF is self-contained.
d.execute_script("""
  const D = window.LAB_DATA || {};
  const ov = D.openvas || {};
  const sev = ov.severities || {};
  document.querySelectorAll('.reveal').forEach(e => e.classList.add('in'));
  document.querySelectorAll('[data-count]').forEach(e => {
    e.dataset.done = '1';
    if (e.id === 'kpiVulns') return;            // filled from real OpenVAS total
    e.textContent = Number(e.dataset.count || 0).toLocaleString('en-US');
  });
  const k = document.getElementById('kpiVulns');
  if (k && ov.total) k.textContent = Number(ov.total).toLocaleString('en-US');
  const kf = document.getElementById('kpiVulnsFoot');
  if (kf && ov.total) kf.textContent = `${(sev.critical || 0)} حرجة · ${(sev.high || 0)} عالية`;
  document.querySelectorAll('.vuln').forEach(e => e.classList.add('open'));
  window.scrollTo(0, 0);
""")
time.sleep(2)

res = d.execute_cdp_cmd("Page.printToPDF", {
    "printBackground": True,
    "preferCSSPageSize": True,
    "displayHeaderFooter": False,
    "scale": 1.0,
})
OUT.write_bytes(base64.b64decode(res["data"]))
print("saved", OUT, OUT.stat().st_size // 1024, "KB")
d.quit()
