"""Run against the local read-only dashboard with an isolated browser profile."""
from pathlib import Path
from shutil import which
from playwright.sync_api import sync_playwright

with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=which('chromium'),args=['--enable-unsafe-swiftshader'])
    page=browser.new_page(viewport={'width':1440,'height':900},reduced_motion='reduce')
    page.set_default_timeout(6000)
    errors=[]
    page.on('pageerror',lambda e:errors.append(str(e)))
    page.on('console',lambda m:print(m.text[:110]) if m.type=='error' else None)
    base='http://127.0.0.1:8093/'
    page.goto(base)
    def ask(question,expected):
        page.fill('#cl-text',question)
        page.press('#cl-text','Enter')
        page.wait_for_function("""expected=>document.querySelector('#cl-log .cl-msg:last-of-type')?.innerText.includes(expected) ||
            [...document.querySelectorAll('#cl-log .cl-msg')].at(-1)?.innerText.includes(expected)""",arg=expected)
    page.click('#cl-open')
    page.wait_for_selector('#cl-model:enabled',timeout=17000)
    print('Public models:',page.locator('#cl-model option').all_text_contents())
    page.route('**/api/report/models',lambda route:route.fulfill(json={'models':['test','another'],'account':True}))
    ask_button=page.locator('#cl-send')
    page.fill('#cl-text','test question')
    ask_button.click()
    page.wait_for_selector('#cl-key')
    assert not page.locator('.cl-meta').count()
    calls=[]
    def mock(route):
        if route.request.post_data_json.get('check'):
            route.fulfill(json={'source':'model','model':'test','verified':True})
            return
        assert route.request.post_data_json['model']=='another'
        calls.append(route.request.post_data_json['turns'])
        route.fulfill(json={'source':'model','model':'test','text':'response '+str(len(calls))})
    page.route('**/api/report/chat',mock)
    page.fill('#cl-key','mock-key-only')
    page.click('#cl-verify')
    page.wait_for_selector('#cl-settings',state='hidden')
    page.select_option('#cl-model','another')
    ask('first','response 1')
    ask('second','response 2')
    assert calls[-1]==['first','response 1','second']
    assert 'mock-key-only' not in page.evaluate('JSON.stringify(localStorage)')
    page.reload()
    page.click('#cl-open')
    assert 'response 2' in page.inner_text('#cl-log')
    assert not errors,errors
    browser.close()
    print('Model-only UI checks passed')
