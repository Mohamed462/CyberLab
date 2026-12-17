"""Optional offline Chromium checks. Requires Playwright and Chromium."""
from pathlib import Path
from shutil import which
from playwright.sync_api import sync_playwright

static = Path(__file__).resolve().parents[1] / 'platform/static'
with sync_playwright() as pw:
    for webgl in (True, False):
        browser = pw.chromium.launch(executable_path=which('chromium'),
            args=['--enable-unsafe-swiftshader' if webgl else '--disable-webgl'])
        page = browser.new_page(offline=True, reduced_motion='reduce')
        page.set_default_timeout(8000)
        errors = []
        page.on('pageerror', lambda error: errors.append(str(error)))
        page.goto((static / 'gallery.html').as_uri())
        for width in (1440, 390):
            page.set_viewport_size({'width': width, 'height': 940})
            for link in page.locator('.scene-strip a').all():
                link.click()
                key = link.get_attribute('href')[1:]
                active = page.locator('#view-' + key + '.active')
                active.locator('canvas' if webgl else '.scene-still').wait_for()
                assert page.evaluate('document.documentElement.scrollWidth') <= width
                if webgl:
                    assert page.locator('canvas').count() == 1
                    active.locator('canvas').press('ArrowLeft')
                    assert page.locator(".orbit-tools").count() == 0
                    active.locator("canvas").press("-")
                print(width, key, 'WebGL' if webgl else 'static', flush=True)
        page.locator('.view.active a[href="review.html"]').first.click()
        page.locator('#levels button').first.click()
        assert page.locator('#levels button').first.get_attribute('aria-pressed') == 'true'
        page.locator('#lang').click()
        assert page.locator('html').get_attribute('lang') == 'en'
        assert not errors, errors
        browser.close()
