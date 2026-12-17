const data=/*DATA*/;
const $=id=>document.getElementById(id);
const colors=['#ff657f','#ff995d','#f9cd65','#59dcb9','#7792bb'];
const sum=list=>list.reduce((a,b)=>a+b,0);
let english=false, selected=-1;
const t=(ar,en)=>english?en:ar;
function add(parent,tag,text=''){
  const node=document.createElement(tag);
  node.textContent=text;
  parent.append(node);
  return node;
}
function render(){
  document.documentElement.dir=english?'ltr':'rtl';
  document.documentElement.lang=english?'en':'ar';
  const labels=t(['حرجة','عالية','متوسطة','منخفضة','معلوماتية'],['Critical','High','Medium','Low','Informational']);
  const total=sum(data.counts);
  const fields={
    explore:t('استعرض النتائج ↓','Explore results ↓'),
    mode:t('نتائج محفوظة','Recorded results'),lang:t('EN','عربي'),
    full:document.fullscreenElement?t('خروج','Exit'):t('ملء الشاشة','Fullscreen'),
    pdf:t('طباعة / PDF','Print / PDF'),title:t('ملخص التقييم الأمني','Security assessment'),
    date:t('انتهاء التقييم','Assessment ended')+' · '+String.fromCodePoint(8294)+data.date.replace('T',' ').replace('Z',' UTC')+String.fromCodePoint(8297),
    risk:t('توزيع السجلات','Record distribution'),total,records:t('سجل','records'),
    groups:t('أكبر فئات النتائج','Top result families')+' · '+(selected<0?t('كل السجلات','All records'):labels[selected]),
    hint:t('اختر مستوى من الرسم لتصفية الفئات. اضغط عليه مجددًا لإلغاء التصفية.','Choose a level to filter. Select it again to reset.')
  };
  for(const [id,value] of Object.entries(fields)) $(id).textContent=value;
  for(const id of ['stats','levels','bars']) $(id).replaceChildren();
  [sum(data.counts.slice(0,4)),data.ports,data.packets].forEach((n,i)=>{
    const card=add($('stats'),'div');
    add(card,'span',t(['نتائج أمنية','منافذ مفتوحة','حزم مسجلة'],['Security findings','Open ports','Captured packets'])[i]);
    add(card,'b',n);
  });
  let angle=0;
  const stops=data.counts.map((n,i)=>{
    const button=add($('levels'),'button',labels[i]);
    add(button,'strong',n);
    button.style.setProperty('--color',colors[i]);
    button.setAttribute('aria-pressed',selected===i);
    button.onclick=()=>{selected=selected===i?-1:i;render();$('levels').children[i].focus({preventScroll:true})};
    const start=angle;
    angle+=360*n/(total||1);
    return colors[i]+' '+start+'deg '+angle+'deg';
  });
  $('ring').style.background=total?'conic-gradient('+stops.join(',')+')':'#243651';
  const groups=new Map();
  data.families.forEach((group,i)=>{
    if(selected>=0 && i!==selected)return;
    for(const [key,n] of Object.entries(group)) groups.set(key,(groups.get(key)||0)+n);
  });
  const top=[...groups].sort((a,b)=>b[1]-a[1]).slice(0,7);
  if(!top.length) $('bars').textContent=t('لا توجد تفاصيل','No details');
  for(const [key,n] of top){
    const row=add($('bars'),'div',key+' · '+n);
    row.dir='ltr';
    add(add(row,'i'),'em').style.width=(100*n/top[0][1])+'%';
  }
  const gap=total-sum(data.details);
  $('qualityTitle').textContent=t('مطابقة بيانات التقرير','Report reconciliation')+' · '+
    (gap?t('فرق السجلات ','Record gap ')+gap:t('متطابقة','Matched'));
  $('explain').textContent=t('المقارنة تشمل كل المستويات حتى عند تصفية الرسم. الفرق لا يُحتسب نتيجة إضافية.',
    'All levels are included regardless of chart filters. Gaps are not counted as extra findings.');
  $('headings').replaceChildren();
  $('checks').replaceChildren();
  const heading=add($('headings'),'tr');
  for(const name of t(['المستوى','الملخص','التفاصيل','الفرق'],['Level','Summary','Details','Gap'])){
    add(heading,'th',name).scope='col';
  }
  [...labels,t('الإجمالي','Total')].forEach((label,i)=>{
    const expected=data.counts[i]??total, actual=data.details[i]??sum(data.details);
    const row=add($('checks'),'tr');
    add(row,'th',label).scope='row';
    for(const n of [expected,actual,expected-actual])add(row,'td',n);
    if(expected!==actual)row.className='gap';
  });
  $('export').textContent=t('تنزيل المقارنة CSV','Download comparison CSV');
  const missing=data.counts.map((n,i)=>n-data.details[i] ? labels[i]+' '+(n-data.details[i]):'').filter(Boolean);
  $('note').textContent=t('إجمالي السجلات في الملخص ','Summary records ')+total+
    t('، والمتاح لتوزيع الفئات ',' · available for grouping ')+sum(data.details)+
    (missing.length?t('، والفرق حسب المستوى ',' · missing by level ')+missing.join(' / '):'');
}
$('export').onclick=()=>{
  const csv=Array.from($('quality').querySelectorAll('tr'),row=>
    Array.from(row.cells,cell=>cell.textContent).join(',')).join('\r\n');
  const link=document.createElement('a');
  link.href=URL.createObjectURL(new Blob(['\ufeff',csv],{type:'text/csv;charset=utf-8'}));
  link.download='CyberLab-summary.csv';
  link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),1000);
};
$('explore').onclick=()=>$('stats').scrollIntoView({behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'instant':'smooth'});
$('lang').onclick=()=>{english=!english;render()};
$('pdf').onclick=()=>window.print();
$('full').hidden=!document.fullscreenEnabled;
$('full').onclick=()=>document.fullscreenElement?document.exitFullscreen():document.documentElement.requestFullscreen();
document.onfullscreenchange=render;
render();

let generation=0;
function briefLabels(){
  $('ask').textContent=t('✦  ملخص ذكي','✦  Insights');
  $('brief-title').textContent=t('قراءة في النتائج','Report insights');
  $('overview').textContent=t('لخّص التقرير','Summarize');
  $('quality-mode').textContent=t('اشرح فرق السجلات','Explain the gap');
  $('privacy').textContent=t('عند تفعيل النموذج، يرسل طلبك الأعداد الإجمالية فقط إلى byNara. لا تُرسل عناوين أو سجلات خام.',
    'If configured, byNara receives aggregate counts only when you request a summary. No addresses or raw logs are sent.');
  $('answer').textContent=$('source').textContent='';
  $('brief').removeAttribute('aria-busy');
  generation++;
}
function offlineBrief(mode){
  const n=sum(data.counts),details=sum(data.details),findings=n-data.counts[4];
  if(mode==='quality')return t('إجمالي السجلات '+n+'، والمتاح بالتفصيل '+details+'، والفرق '+(n-details)+'.',
    n+' total records, '+details+' detailed records. Gap: '+(n-details)+'.');
  return t('سجّل التقرير '+findings+' نتيجة أمنية، منها '+data.counts[0]+' حرجة و'+data.counts[1]+' عالية. عدد الحزم المسجلة '+data.packets+'.',
    findings+' findings, including '+data.counts[0]+' critical and '+data.counts[1]+' high. Recorded packets: '+data.packets+'.');
}
async function requestBrief(mode){
  if($('brief').getAttribute('aria-busy')==='true')return;
  const turn=++generation;
  $('brief').setAttribute('aria-busy','true');
  $('answer').textContent=t('جارٍ إعداد الملخص…','Preparing summary…');
  $('source').textContent='';
  let result;
  try{
    if(location.protocol==='file:')throw Error();
    const response=await fetch('/api/report/brief',{method:'POST',
      headers:{'Content-Type':'application/json','X-CyberLab':'report'},
      body:JSON.stringify({lang:english?'en':'ar',mode}),signal:AbortSignal.timeout(21000)});
    if(!response.ok)throw Error();
    result=await response.json();
    if(!result.text)throw Error();
  }catch{result={source:'local',reason:'offline',text:offlineBrief(mode)}}
  if(turn!==generation)return;
  $('brief').removeAttribute('aria-busy');
  $('answer').textContent=result.text;
  const reasons={unconfigured:t('المفتاح غير مضبوط','No key configured'),offline:t('بدون اتصال','Offline'),
    auth:t('تعذّر توثيق المفتاح','Authorization failed'),busy:t('الخدمة مشغولة','Service busy')};
  $('source').textContent=result.source==='model'?t('ملخص مولّد • ','Generated by ')+result.model:
    t('حساب محلي • ','Local calculation • ')+(reasons[result.reason]||t('الخدمة غير متاحة','Service unavailable'));
}
$('overview').onclick=()=>requestBrief('overview');
$('quality-mode').onclick=()=>requestBrief('quality');
$('ask').onclick=()=>{$('brief').scrollIntoView({block:'center'});$('overview').focus({preventScroll:true})};
$('lang').addEventListener('click',briefLabels);
briefLabels();
