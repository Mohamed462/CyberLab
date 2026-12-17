"""Offline report regression checks. Run with Playwright and Chromium."""
import csv
from pathlib import Path
from shutil import which
from playwright.sync_api import sync_playwright

url=(Path(__file__).resolve().parents[1]/'platform/static/review.html').as_uri()
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=which('chromium'),args=['--enable-unsafe-swiftshader'])
    page=browser.new_page(offline=True,reduced_motion='reduce')
    errors=[]
    page.on('pageerror',lambda error: errors.append(str(error)))
    page.goto(url)
    page.locator('#qualityTitle').click()
    for width in (390,1440):
        page.set_viewport_size({'width':width,'height':900})
        for language in ('ar','en'):
            assert page.locator('html').get_attribute('lang')==language
            assert page.evaluate('document.documentElement.scrollWidth')<=width
            page.locator('#levels button').first.click()
            assert page.locator('#checks tr').count()==6
            assert page.locator('#checks tr').last.locator('td').all_text_contents()==['160','159','1']
            with page.expect_download(timeout=6000) as download:
                page.locator('#export').click()
            with download.value.path().open(encoding='utf-8-sig') as f:
                rows=list(csv.reader(f))
            assert len(rows)==7 and rows[-1][1:]==['160','159','1']
            assert rows[-2][1:]==['92','91','1']
            assert rows[-1][0]==('الإجمالي' if language=='ar' else 'Total')
            print(width,language,'OK')
            page.locator('#lang').click()
    assert not errors, errors
    browser.close()
