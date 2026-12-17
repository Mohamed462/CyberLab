"""Export the visual gallery without live scripts, forms or API connections."""
from pathlib import Path
from bs4 import BeautifulSoup

root = Path(__file__).resolve().parents[1] / 'platform'
page = BeautifulSoup((root/'templates/index.html').read_text(), 'html.parser')
page.title.string = 'CyberLab | معرض المجسمات'
page.select_one('script[src="/static/app.js"]').decompose()
for selector in ['.sidebar-foot','.topbar-meta','.hero-actions','.radar','.float-chip']:
    for node in page.select(selector):
        node.decompose()
page.select_one('.eyebrow').string='معاينة تفاعلية • بدون اتصال'
page.select_one('.brand small').string='معرض ثلاثي الأبعاد'
page.select_one('.hero-copy .lead').string='اختر أي قسم من القائمة لاستكشاف المجسّم الخاص به. اسحب للتدوير أو استخدم الأسهم ومفتاحي + و−.'
captions=[
    'شبكة من النقاط المضيئة تدور حول نواة هندسية. اسحب المجسّم لاستكشاف عمق الروابط.',
    'تتحرك آلاف النقاط في موجة واحدة. أوقف الحركة وغيّر زاوية الرؤية لاستكشاف سطحها.',
    'درع متعدد الطبقات بحواف مضيئة. أدره لمشاهدة التفاصيل الجانبية.',
    'منحنى متصل يلتف حول نفسه. جرّب تكبيره لاستكشاف البنية الشبكية للسطح.',
    'طبقات عائمة تمثل صفحات التقرير. افتح ملخص النتائج المحفوظة لاستعراض الرسوم البيانية.'
]
for i,section in enumerate(page.select('.view')):
    for node in section.find_all(recursive=False)[1:]:
        node.decompose()
    if i:
        head=section.select_one('.view-head')
        head.find_all(recursive=False)[1].decompose()
        head.p.string=captions[i-1]
        head.append(BeautifulSoup('<a class="case-ribbon" href="review.html">فتح تقرير النتائج ↗</a>','html.parser'))
    section.append(BeautifulSoup('<p class="panel">معاينة بصرية فقط • المجسّمات لا تمثّل نشاط الشبكة. أدوات المعمل غير متصلة بهذه النسخة.</p>','html.parser'))
script=page.new_tag('script',src='orbit/preview.js')
page.body.append(script)
(root/'static/gallery.html').write_text(str(page).replace('/static/',''))
