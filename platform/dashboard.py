"""Render the original six tabs in read-only mode without importing the lab runtime."""
from pathlib import Path
from bs4 import BeautifulSoup
from flask import abort, send_from_directory

HERE = Path(__file__).resolve().parent
DOCUMENTS = {
    'nmap': 'scans/Nmap_Report.pdf',
    'wireshark': 'pcap/Wireshark_Report.pdf',
    'openvas': 'openvas/OpenVAS_Report.pdf',
    'metasploit': 'logs/Metasploit_Report.pdf',
    'reports': 'report/CyberLab_Report.pdf',
    'presentation': 'presentation/CyberLab_Presentation.pptx',
}


def document(key):
    if key not in DOCUMENTS:
        abort(404)
    return send_from_directory(HERE.parent, DOCUMENTS[key])


def fragment(html):
    return BeautifulSoup(html, 'html.parser')


def render(values):
    page = fragment((HERE/'templates/index.html').read_text())
    page.title.string = 'CyberLab | لوحة مراجعة الاختبارات'
    page.select_one('script[src="/static/app.js"]')['src'] = '/static/orbit/dashboard.js'
    page.select_one('.sidebar-foot').replace_with(fragment('''
      <div class="sidebar-foot"><div class="side-card">عرض للقراءة فقط<br>أدوات المعمل غير متصلة</div>
      <a class="btn ghost" href="/review.html">ملخص النتائج والرسوم ↗</a></div>'''))
    page.select_one('.overview-bottom').decompose()
    page.select_one('.hero-actions').replace_with(fragment('''
      <div class="hero-actions"><button class="btn primary" data-goto="nmap">استعراض الاختبارات</button>
      <button class="btn ghost" data-goto="reports">ملفات التسليم</button></div>'''))
    count = values['total'] - values['log']
    texts = {
        '.brand small':'مراجعة نتائج الاختبارات', '.eyebrow':'CyberLab • مراجعة الاختبارات',
        '.kicker':'الحالة 01  /  بيانات محفوظة', '#topTargetPill':'قراءة فقط',
        '#clockText':'نتائج محفوظة', '.section-head h2':'شاشات الاختبار',
        '.section-head .phase-tag':'01 — 04', '.section-head p':'اختر مرحلة لمراجعة شاشتها وتقريرها.',
        '#ovFcNmap':str(values['ports']), '#ovFcCap':str(values['packets']),
        '#ovFcGvm':str(values['total']), '#ovFcMsf':'PDF',
        '#ovTargetPorts':f"{values['ports']} منفذًا مفتوحًا في التقرير",
        '#ovGvmTitle':f'{count} نتيجة أمنية', '#ovGvmSub':f"{values['total']} سجلًا إجمالًا",
        '#ovMsfTitle':'تقرير محفوظ', '#ovMsfSub':'المرحلة الرابعة',
        '#ovCapTitle':f"{values['packets']} حزمة", '#ovCapSub':'ملف الالتقاط المحفوظ',
    }
    for selector, text in texts.items():
        page.select_one(selector).string = text
    page.select_one('#ovCapTitle').find_previous('small').string = 'تحليل الحزم'
    summaries = [
        f"سجّل التقرير {values['ports']} منفذًا مفتوحًا.",
        f"يتضمّن ملف الالتقاط {values['packets']} حزمة.",
        f"{count} نتيجة أمنية و{values['log']} سجلًا معلوماتيًا.",
        'تقرير المرحلة الرابعة متاح للمراجعة بصيغة PDF.',
    ]
    for card, text in zip(page.select('.tool-card'), summaries):
        key = card['data-goto']
        card.p.string = text
        card.select_one('.badge').string = 'محفوظ'
        card.select_one('.go-arrow').string = 'فتح الشاشة ←'
        section = page.select_one('#view-' + key)
        head = section.select_one('.view-head')
        head.p.string = text
        head.find_all(recursive=False)[1].replace_with(fragment('<div class="guard-badge">قراءة فقط</div>'))
        section.select_one('.view-head').insert_after(fragment(f'''
          <div class="panel"><div class="panel-head"><h3>نتائج المرحلة المحفوظة</h3>
          <div class="hero-actions"><a class="btn primary" href="/documents/{key}" target="_blank" rel="noopener">فتح التقرير ↗</a>
          <a class="btn ghost" href="/documents/{key}" download>تنزيل PDF</a></div></div>
          <p class="panel-desc">عناصر التشغيل أدناه للعرض فقط. لا توجد جلسة حيّة.</p></div>'''))
        for field in section.select('button, input, textarea, select'):
            field['disabled'] = ''
            field['title'] = 'غير متاح في وضع القراءة'
        for link in section.select('a[href]:not([href^="/documents/"])'):
            link.decompose()
        for node in section.select('.terminal-panel,.scenario-panel,.grid-3,.two-col'):
            node['inert']=''
        for node in section.find_all(string=True):
            if any(word in node for word in ('جارٍ الفحص','جارٍ الاتصال','جارٍ التحميل','جاري التحميل')):
                node.replace_with('غير متصل')
    for card in page.select('#reportsGrid .report-card'):
        kept = False
        for link in card.select('a'):
            key = next((k for k,v in DOCUMENTS.items() if link.get('href')=='/files/'+v),None)
            if key:
                link['href']='/documents/'+key
                kept=True
            else:
                link.decompose()
        if not kept:
            card.decompose()
        else:
            for raw in card.select('.raw-links'):
                raw.decompose()
    page.select_one('#view-reports .view-head p').string='التقرير النهائي وتقارير المراحل الأربع والعرض التقديمي.'
    return str(page)
