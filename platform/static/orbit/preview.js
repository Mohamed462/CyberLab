(()=>{
 const buttons=[...document.querySelectorAll('.nav-item')];
 function show(){
  const selected=buttons.find(b=>b.dataset.tab===location.hash.slice(1))||buttons[0];
  for(const b of buttons){
   b.classList.toggle('active',b===selected);
   b.setAttribute('aria-pressed',b===selected);
   document.getElementById('view-'+b.dataset.tab).classList.toggle('active',b===selected);
  }
  document.getElementById('pageTitle').textContent=selected.querySelector('span').textContent;
  window.scrollTo(0,0);
 }
 buttons.forEach(b=>b.onclick=()=>location.hash=b.dataset.tab);
 window.addEventListener('hashchange',show);show();
})();
(()=>{
 const strip=document.createElement('nav');
 strip.className='scene-strip';strip.setAttribute('aria-label','معاينات المشاهد');
 const content=document.querySelector('.content');
 content.append(strip);
 document.querySelectorAll('.nav-item').forEach(btn=>{
  const key=btn.dataset.tab;
  const link=document.createElement('a'),img=new Image();
  link.href='#'+key;img.src='orbit/'+key+'.jpg';img.alt='';
  link.append(img,btn.querySelector('span').textContent);strip.append(link);
  const header=document.querySelector('#view-'+key+' .view-head, #view-'+key+' .hero-visual');
  const still=img.cloneNode();
  still.className='scene-still';still.alt='معاينة ثابتة للمجسّم';
  header.append(still);
 });
 function mark(){
  for(const link of strip.children)link.setAttribute('aria-current',link.hash===(location.hash||'#overview')?'page':'false');
 }
 addEventListener('hashchange',mark);mark();
})();
