#!/usr/bin/env python3
"""Capture final GSA screenshots after the OpenVAS scan completes."""
import time, pathlib
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By

ROOT = pathlib.Path(__file__).resolve().parent.parent
EV = ROOT / "evidence"
PW = os.environ.get("GVM_PASS", "")

opts = Options(); opts.binary_location = "/usr/bin/chromium"
for a in ["--headless=new", "--no-sandbox", "--disable-gpu", "--ignore-certificate-errors",
          "--window-size=1600,1000", "--hide-scrollbars"]:
    opts.add_argument(a)
d = webdriver.Chrome(service=Service("/usr/bin/chromedriver"), options=opts)
d.set_window_size(1600, 1000)
d.get("https://127.0.0.1:9392/login"); time.sleep(2)
d.find_element(By.NAME, "username").send_keys("admin")
d.find_element(By.NAME, "password").send_keys(PW)
d.find_element(By.XPATH, "//button[contains(., 'Sign in')]").click()
time.sleep(6)

def nav(label, wait=4):
    d.find_element(By.XPATH, f"//*[normalize-space(text())='{label}']").click()
    time.sleep(wait)

# Task list — should show 100% / Done
nav("Scans", 2); nav("Tasks", 5)
d.save_screenshot(str(EV / "gsa_tasks_done.png"))
print("tasks:", d.find_element(By.TAG_NAME, "body").text[:400].replace("\n", " | "))

# Reports list
nav("Scans", 2); nav("Reports", 5)
body = d.find_element(By.TAG_NAME, "body").text
print("reports:", body[:500].replace("\n", " | "))
d.save_screenshot(str(EV / "gsa_reports.png"))

# Open the newest report row
try:
    rows = d.find_elements(By.XPATH, "//*[contains(text(),'CyberLab')]")
    clicked = False
    for r in rows:
        try:
            r.click(); clicked = True; break
        except Exception:
            pass
    time.sleep(6)
    if clicked:
        d.save_screenshot(str(EV / "gsa_report_detail.png"))
        print("detail url:", d.current_url)
        print(d.find_element(By.TAG_NAME, "body").text[:700].replace("\n", " | "))
except Exception as e:
    print("detail fail:", e)

# Dashboard with completed scan
nav("Dashboards", 4)
d.save_screenshot(str(EV / "gsa_dashboard_done.png"))
d.quit()
print("saved screenshots")
