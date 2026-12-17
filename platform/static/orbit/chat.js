(()=>{
 const root=document.createElement('div');
 root.id='cl-chat';
 root.innerHTML=`<button id="cl-open" class="hot" aria-expanded="false" aria-controls="cl-box"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M21 12a9 9 0 01-13 8l-5 1 1-5A9 9 0 1121 12Z"/><path d="M12 6l1.5 4.5L18 12l-4.5 1.5L12 18l-1.5-4.5L6 12l4.5-1.5Z"/></svg>Ember</button>
 <div id="cl-box" role="dialog" aria-labelledby="cl-name" hidden>
 <div class="cl-row"><div id="cl-name" class="cl-brand"></div><button id="cl-lang"></button><button id="cl-new"></button><button id="cl-close">×</button></div>
 <div class="cl-row cl-tools"><select id="cl-history"></select><button id="cl-save"></button><button id="cl-delete"></button></div>
 <div id="cl-connect" hidden class="cl-note"><button id="cl-toggle"></button>
 <div class="cl-picker"><select id="cl-model" dir="ltr" disabled></select><button id="cl-refresh">↻</button></div>
 <div id="cl-count" role="status"></div><div id="cl-settings" hidden><p id="cl-disclosure"></p><input type="password" id="cl-key" autocomplete="off" maxlength="512" placeholder="byNara API key" aria-label="byNara API key">
 <button id="cl-verify" class="hot"></button><button id="cl-disconnect"></button></div>
 <div id="cl-status" role="status"></div></div>
 <div id="cl-log" class="cl-log" role="log" aria-live="polite"></div>
 <div id="cl-note" class="cl-note"></div>
 <form class="cl-row"><textarea id="cl-text" maxlength="600" dir="auto" required></textarea><button id="cl-send" class="hot"></button></form></div>`;
 document.body.append(root);
 const $=name=>root.querySelector('#cl-'+name);
 let sessionKey='',scanId=0,account=false,selected='';
 const storeKey='cyberlab.ember.chats.v1';
 let en=document.documentElement.lang==='en',threads=[],current,pending=null,stored=true;
 const t=(ar,english)=>en?english:ar;
 const node=(tag,text,parent,cls='')=>{
  const item=document.createElement(tag);item.className=cls;item.textContent=text;parent.append(item);return item;
 };
 try{
  const saved=JSON.parse(localStorage.getItem(storeKey)||'{}');
  if(Array.isArray(saved.threads))threads=saved.threads.filter(c=>typeof c?.id==='string'&&Array.isArray(c.messages)&&c.messages.every(m=>typeof m?.text==='string'));
  current=threads.find(c=>c.id===saved.active)||threads[0];
  if(typeof saved.en==='boolean')en=saved.en;
 }catch{stored=false}
 function fresh(){return {id:crypto.randomUUID(),messages:[]}}
 current??=fresh();
 function persist(){
  try{localStorage.setItem(storeKey,JSON.stringify({threads,active:current.id,en}));stored=true}
  catch{stored=false}
  $('note').textContent=stored?'':t('الحفظ غير متاح.','Storage unavailable.');
 }
 function cancel(){pending?.abort();pending=null}
 function labels(){
  root.dir=en?'ltr':'rtl';root.lang=en?'en':'ar';
  $('toggle').textContent=account?t('● متصل بـ byNara','● byNara connected'):t('ربط byNara','Connect byNara');
  $('model').setAttribute('aria-label',t('الموديلات المجانية','Free models'));
  $('refresh').title=t('تحديث الموديلات','Refresh models');
  $('refresh').setAttribute('aria-label',$('refresh').title);
  $('disclosure').textContent=t('الفحص يطلب قائمة حسابك من byNara بدون توليد رد. المفتاح للتبويب الحالي فقط. راجع حصتك قبل الإرسال.','Check your account list without generating a reply. Key stays in this tab. Check your quota before sending.');
  $('verify').textContent=t('فحص موديلات حسابي','Check my models');
  $('disconnect').textContent=t('قطع الاتصال','Disconnect');
  $('disconnect').hidden=!sessionKey;
  $('name').textContent=t('✦ مساعد Ember','✦ Ember assistant');
  $('lang').textContent=t('EN','عربي');
  $('new').textContent=t('＋ جديد','＋ New');
  $('close').setAttribute('aria-label',t('إغلاق','Close'));
  $('history').setAttribute('aria-label',t('المحادثات','Conversations'));
  $('save').textContent=t('تصدير','Export');
  $('delete').textContent=t('حذف','Delete');
  $('text').placeholder=t('اسألني عن التقرير…','Ask about the report…');
  $('text').setAttribute('aria-label',$('text').placeholder);
  $('send').textContent=pending?t('إيقاف','Stop'):t('إرسال','Send');
  $('text').required=!pending;
  $('history').replaceChildren();
  for(const c of threads.includes(current)?threads:[current,...threads]){
   const opt=node('option',c.messages[0]?.text.slice(0,40)||t('محادثة جديدة','New conversation'),$('history'));
   opt.value=c.id;opt.selected=c===current;
  }
  $('save').disabled=$('delete').disabled=!current.messages.length;
 }
 function bubble(m){
  const wrap=node('div','',$('log'),'cl-msg'+(m.user?' cl-user':''));
  node('div',m.text,wrap).dir='auto';
  if(!m.user){
   const meta=node('div',m.source||t('محلي','Local'),wrap,'cl-meta');
   const copy=node('button',t('نسخ','Copy'),meta);
   copy.onclick=async()=>{
    try{await navigator.clipboard.writeText(m.text);copy.textContent=t('تم النسخ','Copied')}
    catch{copy.textContent=t('حدّد النص للنسخ','Select text to copy')}
   };
  }
 }
 function draw(){
  labels();$('log').replaceChildren();
  if(!current.messages.length){
   node('div',t('أهلًا! أقدر أساعدك تفهم أرقام التقييم المحفوظ. جرّب سؤال من دول أو اكتب سؤالك.','Hi! I can explain the saved assessment. Choose a question or type your own.'),$('log'),'cl-msg');
  }
  for(const m of current.messages)bubble(m);
  if(pending)node('div',t('✦  براجع الأرقام…','✦  Checking the figures…'),$('log'),'cl-wait');
  else{
   const ideas=node('div','',$('log'),'cl-ideas');
   const options=t(['لخّص التقرير','اشرح فرق السجلات','توزيع الخطورة','عدد الحزم','عدد المنافذ'],['Summarize report','Explain record gap','Severity breakdown','Packet count','Open ports']);
   const order={'#openvas':2,'#wireshark':3,'#nmap':4,'#reports':1};
   if(order[location.hash])options.unshift(...options.splice(order[location.hash],1));
   for(const q of options)node('button',q,ideas).onclick=()=>ask(q);
  }
  persist();$('log').scrollTop=$('log').scrollHeight;
 }
 function switchTo(thread){
  cancel();current=thread;$('text').value='';draw();$('text').focus();
 }
 function connectionError(code,ref){
  const message={
   auth:t('401 • المفتاح غير صالح. راجع المفتاح الكامل بما فيه البادئة sk-nry-.','401 • Invalid API key. Check the full key including sk-nry-.'),
   provider_filter:t('Cloudflare 1010 • تعذّر تمرير الطلب للمزوّد. تواصل مع دعم byNara.','Cloudflare 1010 • Request blocked before authentication. Contact byNara support.'),
   forbidden:t('403 • الوصول مرفوض. راجع صلاحيات الحساب والموديل مع المزوّد.','403 • Access denied. Check account and model access.'),
   model_missing:t('404 • الموديل أو المسار غير متاح.','404 • Model or endpoint unavailable.'),
   unconfigured:t('لم يصل مفتاح صالح للخادم المحلي. أعد إدخاله في هذا التبويب.','No usable key reached the local server. Enter it again in this tab.'),
   busy:t('الخدمة مشغولة أو تم بلوغ حد الطلبات.','Service busy or rate limit reached.'),
   local_only:t('افتح التطبيق من 127.0.0.1:8093.','Open the app at 127.0.0.1:8093.'),
   catalogue:t('تعذّر تحميل القائمة. اضغط تحديث.','Could not load models. Refresh to retry.'),
   not_free:t('الموديل غير متاح ضمن المجاني لحسابك. حدّث القائمة.','Model not available as free for your account. Refresh the list.'),
   provider_request:t('400 • رفض المزوّد الطلب. راجع رقم الطلب مع الدعم.','400 • Provider rejected the request. Contact support with the request ID.'),
   provider_policy:t('400 • رفض المزوّد الطلب وفق سياسة المحتوى.','400 • Provider content policy rejection.'),
   provider_model:t('400 • المزوّد رفض إعداد الموديل.','400 • Provider rejected the model configuration.'),
   provider_balance:t('400 • راجع رصيد الحساب عند المزوّد.','400 • Check your provider balance.'),
   provider_size:t('400 • راجع طول المحادثة وحدود الموديل.','400 • Check context and token limits.'),
   invalid_request:t('400 • رفض محلي قبل الإرسال. راجع طول الرسالة ولا تضع المفتاح فيها.','Invalid message format.')
  };
  return (message[code]||t('لم يصل رد صالح من الموديل.','No usable model response.'))+(ref?' · ID '+ref:'');
 }
 async function ask(question){
  question=question.trim();if(!question||pending)return;
  if(/sk-[a-z0-9_-]{12,}/i.test(question)||(sessionKey&&question.includes(sessionKey))){
   $('text').value='';$('note').textContent=t('استخدم خانة ربط byNara للمفتاح.','Use the byNara connection field for keys.');return;
  }
  if(location.origin!=='http://127.0.0.1:8093'){
   $('note').textContent=t('افتح التطبيق على 127.0.0.1:8093 للاتصال بالنموذج.','Open 127.0.0.1:8093 to use the model.');return;
  }
  if(!account||!selected){
   $('settings').hidden=false;
   $('status').textContent=t('افحص موديلات حسابك واختر موديلًا أولًا.','Check your account and select a model first.');return;
  }
  const controller=new AbortController(), thread=current;
  const turns=[];
  for(let i=thread.messages.length-1;i>0&&turns.length<6;i--){
   const answer=thread.messages[i],prompt=thread.messages[i-1];
   if(answer.remote&&prompt.user){turns.unshift(prompt.text,answer.text);i--}
  }
  turns.push(question);
  pending=controller;
  if(!threads.includes(thread))threads.unshift(thread);
  thread.messages.push({user:true,text:question});
  $('text').value='';$('status').textContent='';draw();
  try{
   const response=await fetch('/api/report/chat',{method:'POST',redirect:'error',cache:'no-store',
     headers:{'Content-Type':'application/json','X-CyberLab':'report',...(sessionKey?{'X-Ember-Key':sessionKey}:{})},
     body:JSON.stringify({lang:en?'en':'ar',model:selected,turns}),signal:AbortSignal.any([controller.signal,AbortSignal.timeout(36000)])});
   const result=await response.json();
   if(pending!==controller)return;
   if(!response.ok||result.source!=='model'||!result.text){
    if(response.status===401){
     sessionKey='';account=false;$('settings').hidden=false;
     $('status').textContent=connectionError(result.error,result.request_id);
    }else $('status').textContent=connectionError(result.error,result.request_id);
    $('text').value=question;
   }else thread.messages.push({text:result.text,source:result.model,remote:true});
  }catch{
   if(pending!==controller)return;
   $('status').textContent=t('الاتصال غير متاح. لم يتم توليد رد.','Connection failed. No answer generated.');
   $('text').value=question;
  }finally{
   if(pending===controller){pending=null;draw();$('text').focus()}
  }
 }
 new MutationObserver(()=>{
  if(!pending){en=document.documentElement.lang==='en';draw()}
 }).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});
 $('connect').hidden=location.origin!=='http://127.0.0.1:8093';
 $('toggle').onclick=()=>{
  $('settings').hidden=!$('settings').hidden;
  $('key').value='';
  if(!$('settings').hidden)$('key').focus();
 };
 function countLabel(){
  const n=$('model').options.length;
  $('count').textContent=n?(account?t('متاح لحسابك','Account list'):t('القائمة العامة','Public list'))+' · '+n+t(' مجاني حسب التصنيف • تخضع للحصة',' free-tier • quota applies'):'';
 }
 async function scan(key=''){
  const id=++scanId;
  const prior=selected;
  selected='';account=false;sessionKey='';
  $('model').replaceChildren();$('model').disabled=true;
  $('refresh').disabled=$('verify').disabled=true;
  $('count').textContent=t('جارٍ فحص الموديلات المجانية…','Checking free models…');
  $('status').textContent='';
  try{
   const response=await fetch('/api/report/models',{method:'POST',redirect:'error',cache:'no-store',
    headers:{'X-CyberLab':'report',...(key?{'X-Ember-Key':key}:{})},signal:AbortSignal.timeout(16000)});
   const result=await response.json();
   if(id!==scanId)return;
   if(!response.ok){$('count').textContent=connectionError(result.error,result.request_id);return}
   if(!result.models.length){$('count').textContent=t('لا توجد موديلات مجانية متاحة.','No free models available.');return}
   account=result.account;sessionKey=account?key:'';
   for(const model of result.models)node('option',model,$('model')).value=model;
   selected=[prior,'muse-ember-1.1-free',result.models[0]].find(m=>result.models.includes(m));
   $('model').value=selected;$('model').disabled=false;
   if(account)$('settings').hidden=true;
   countLabel();
  }catch{if(id===scanId)$('count').textContent=connectionError('catalogue')}
  finally{if(id===scanId){$('refresh').disabled=$('verify').disabled=false;labels()}}
 }
 $('model').onchange=()=>{selected=$('model').value;$('status').textContent=''};
 $('refresh').onclick=()=>scan(sessionKey);
 $('disconnect').onclick=()=>{cancel();$('key').value='';$('settings').hidden=true;scan();draw()};
 $('verify').onclick=()=>{
  const key=$('key').value.trim();$('key').value='';
  if(!/^[!-~]{8,512}$/.test(key)){$('status').textContent=t('أدخل مفتاحًا صالحًا.','Enter a valid key.');return}
  scan(key);
 };
 $('key').onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();$('verify').click()}};
 $('open').onclick=()=>{if(!$('connect').hidden&&!selected)scan();$('box').hidden=false;$('open').hidden=true;$('open').setAttribute('aria-expanded','true');draw();$('text').focus()};
 $('close').onclick=()=>{$('key').value='';$('settings').hidden=true;$('box').hidden=true;$('open').hidden=false;$('open').setAttribute('aria-expanded','false');$('open').focus()};
 $('new').onclick=()=>switchTo(fresh());
 $('lang').onclick=()=>{en=!en;cancel();draw();countLabel()};
 $('history').onchange=()=>switchTo(threads.find(c=>c.id===$('history').value)||fresh());
 $('delete').onclick=()=>{
  if(!confirm(t('حذف المحادثة الحالية من هذا الجهاز؟','Delete this chat from this device?')))return;
  threads=threads.filter(c=>c!==current);switchTo(threads[0]||fresh());
 };
 $('save').onclick=()=>{
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([current.messages.map(m=>(m.user?t('أنت','You'):'Ember · '+m.source)+'\n'+m.text).join('\n\n')],{type:'text/plain;charset=utf-8'}));
  a.download='CyberLab-chat.txt';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
 };
 root.querySelector('form').onsubmit=e=>{e.preventDefault();if(pending){cancel();draw()}else ask($('text').value)};
 root.onkeydown=e=>{
  if(e.key==='Escape')$('close').click();
  if(e.target===$('text')&&e.key==='Enter'&&!e.shiftKey&&!e.isComposing){e.preventDefault();ask($('text').value)}
 };
})();
