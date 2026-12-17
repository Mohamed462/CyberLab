(()=>{
  const tabs = [...document.querySelectorAll('.nav-item[data-tab]')];
  function show(){
    const selected = tabs.find(tab=>tab.dataset.tab===location.hash.slice(1)) || tabs[0];
    for(const tab of tabs){
      const active = tab===selected;
      tab.classList.toggle('active',active);
      tab.setAttribute('aria-pressed',String(active));
      document.getElementById('view-'+tab.dataset.tab).classList.toggle('active',active);
    }
    document.getElementById('pageTitle').textContent=selected.querySelector('span').textContent;
    window.scrollTo(0,0);
  }
  document.querySelectorAll('[data-tab],[data-goto]').forEach(button=>{
    button.onclick=()=>{location.hash=button.dataset.tab||button.dataset.goto};
  });
  window.addEventListener('hashchange',show);
  show();
})();
