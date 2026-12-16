/* ===== CyberLab Live — frontend logic (vanilla JS) ===== */
(function () {
  'use strict';

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  const state = {
    tab: 'overview',
    status: null,
    statusBusy: false,
    presetsLoaded: false,
    nmap: { presets: [], running: false, es: null, activePreset: null, download: null, sawRoot: false },
    cap: { running: false, since: 0, total: 0, elapsed: 0, pcap: null, analysis: null,
           packetEls: [], polling: false, starting: false, stopping: false },
    ov: { loaded: false, loading: false, results: null, filter: 'all', search: '', fastTimer: null,
          starting: false, stopping: false },
    msf: { es: null, status: null, text: '', rootToastShown: false, demoClicked: false, sending: false },
  };

  const TITLES = {
    overview: 'نظرة عامة',
    nmap: 'Nmap — اكتشاف الشبكة',
    wireshark: 'Wireshark / tshark — تحليل الحركة',
    openvas: 'OpenVAS / GVM — اكتشاف الثغرات',
    metasploit: 'Metasploit — اختبار الاستغلال',
    reports: 'التقارير والمخرجات',
  };

  const SEV_LABELS = { critical: 'حرجة', high: 'عالية', medium: 'متوسطة', low: 'منخفضة', log: 'معلوماتية' };
  const GVM_SERVICES = ['redis-server', 'ospd-openvas', 'notus-scanner', 'gvmd', 'gsad'];
  const ACTIVE_TASK_STATES = ['Requested', 'Queued', 'Running', 'Stop Requested'];

  /* ---------- helpers ---------- */
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, c => (
      { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
    ));
  }
  async function api(path, opts = {}) {
    const res = await fetch(path, opts);
    const ct = res.headers.get('content-type') || '';
    let data = null;
    try { data = ct.includes('json') ? await res.json() : await res.text(); } catch (_) { data = null; }
    if (!res.ok) {
      let msg = data && data.error ? data.error : (typeof data === 'string' && data ? data.slice(0, 220) : `HTTP ${res.status}`);
      if (res.status === 409 && data && data.error) msg = data.error;
      const err = new Error(msg);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }
  function post(path, body) {
    return api(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body || {}),
    });
  }
  function toast(msg, kind = 'info', ms = 4200) {
    const box = $('#toasts');
    if (!box) return;
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transform = 'translateY(6px)';
      el.style.transition = '.25s';
      setTimeout(() => el.remove(), 280);
    }, ms);
  }
  function fmtSize(bytes) {
    const n = Number(bytes) || 0;
    if (n >= 1024 * 1024) return (n / 1024 / 1024).toFixed(2) + ' MB';
    if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
    return n + ' B';
  }
  function fmtIso(s) {
    if (!s) return '—';
    return String(s).replace('T', ' ').replace('Z', ' UTC');
  }
  function fmtRelTime(t) {
    const n = Number(t);
    return Number.isFinite(n) ? n.toFixed(3) : String(t || '');
  }
  function protoClass(p) {
    const x = String(p || '').toLowerCase();
    if (x.includes('ftp')) return 'ftp';
    if (x.includes('telnet')) return 'telnet';
    if (x.includes('http')) return 'http';
    if (x === 'tcp') return 'tcp';
    if (x.includes('dns')) return 'dns';
    return '';
  }
  function statusClass(st) {
    const s = String(st || '').toLowerCase();
    if (s.includes('running') || s.includes('ready') || s.includes('done') || s.includes('active') || s.includes('session')) return 'ok';
    if (s.includes('requested') || s.includes('queued') || s.includes('booting') || s.includes('stop')) return 'warn';
    if (s.includes('stopped') || s.includes('error') || s.includes('off') || s.includes('interrupted')) return 'danger';
    return 'idle';
  }

  /* ---------- clock ---------- */
  function tickClock() {
    const el = $('#clockText');
    if (el) el.textContent = new Date().toLocaleTimeString('en-GB', { hour12: false });
  }

  /* ---------- tabs ---------- */
  function switchTab(tab) {
    if (!TITLES[tab]) tab = 'overview';
    state.tab = tab;
    $$('.nav-item').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
    $$('.view').forEach(v => v.classList.toggle('active', v.id === `view-${tab}`));
    const pt = $('#pageTitle');
    if (pt) pt.textContent = TITLES[tab];
    window.scrollTo({ top: 0, behavior: 'smooth' });
    if (tab === 'nmap') { loadPresets(); loadNmapHistory(); }
    if (tab === 'wireshark') { loadCaptureHistory(); if (state.cap.running) captureTick(); }
    if (tab === 'openvas') {
      refreshOpenVasStatus();
      if (!state.ov.loaded && !state.ov.loading) loadOpenVasResults(false);
    }
    if (tab === 'metasploit') { refreshMsfStatus(); }
    if (tab === 'overview') { refreshStatus(); }
  }

  /* ---------- global status ---------- */
  async function refreshStatus() {
    if (state.statusBusy) return;
    state.statusBusy = true;
    try {
      const d = await api('/api/status');
      state.status = d;
      renderStatus(d);
    } catch (e) {
      const pill = $('#topTargetPill');
      if (pill) { pill.className = 'pill bad'; pill.innerHTML = '<span class="dot"></span>تعذّر الاتصال بالخادم'; }
    } finally {
      state.statusBusy = false;
    }
  }

  function renderStatus(d) {
    if (!d) return;
    // top pill
    const online = !!(d.target && d.target.online);
    const tp = $('#topTargetPill');
    if (tp) {
      tp.className = 'pill ' + (online ? 'ok' : 'bad');
      tp.innerHTML = `<span class="dot"></span>${online ? 'الهدف متصل' : 'الهدف غير متصل'}`;
    }
    // sidebar
    setSide('#sideTarget', online ? 'متصل' : 'غير متصل', online ? 'ok' : 'bad');
    const gvmOk = !!(d.gvm && d.gvm.ok);
    setSide('#sideGvm', gvmOk ? 'متصل' : 'متوقف', gvmOk ? 'ok' : 'bad');
    const msfState = d.msf ? d.msf.state : 'off';
    const msfTxt = { ready: 'جاهز', booting: 'إقلاع...', demo: 'سيناريو', session: 'جلسة مفتوحة', off: 'متوقف' }[msfState] || msfState;
    setSide('#sideMsf', msfTxt, msfState === 'off' ? 'bad' : (msfState === 'booting' ? 'warn' : 'ok'));
    const capRun = !!(d.capture && d.capture.running);
    setSide('#sideCap', capRun ? `نشط (${d.capture.count || 0})` : 'متوقف', capRun ? 'ok' : '');
    const sideDot = $('#sideLiveDot');
    if (sideDot) sideDot.className = 'dot' + (online ? '' : ' off');
    if (d.msf) renderMsfStatus(d.msf);

    // overview cards
    const ports = d.target && d.target.ports ? Object.entries(d.target.ports).filter(([, v]) => v).map(([k]) => k) : [];
    const ovTargetIp = $('#ovTargetIp');
    if (ovTargetIp) ovTargetIp.textContent = d.target ? d.target.ip : '172.28.0.10';
    const ovTargetPorts = $('#ovTargetPorts');
    if (ovTargetPorts) ovTargetPorts.textContent = online ? `${ports.length} منافذ مفتوحة: ${ports.join(' · ') || '—'}` : 'الهدف غير متاح';

    const g = d.gvm || {};
    const primary = g.primary || null;
    const pr = primary && primary.last_report ? primary.last_report : null;
    const ovGvmTitle = $('#ovGvmTitle');
    if (ovGvmTitle) ovGvmTitle.textContent = g.ok ? 'GVM متصل' : 'GVM غير متاح';
    const ovGvmSub = $('#ovGvmSub');
    if (ovGvmSub) ovGvmSub.textContent = pr ? `${pr.total} نتيجة · ${pr.counts.critical} حرجة · ${pr.duration}` : (g.error || 'لا يوجد تقرير');
    const ovFcGvm = $('#ovFcGvm');
    if (ovFcGvm) ovFcGvm.textContent = g.ok ? `متصل · ${pr ? pr.total + ' نتيجة' : 'جاهز'}` : 'غير متصل';
    const toolGvmBadge = $('#toolGvmBadge');
    if (toolGvmBadge) {
      toolGvmBadge.textContent = g.ok ? (pr ? `${pr.total} نتيجة` : 'متصل') : 'غير متاح';
      toolGvmBadge.className = 'badge ' + (g.ok ? 'ok' : 'danger');
    }

    const msf = d.msf || { running: false, state: 'off', uptime: 0 };
    const ovMsfTitle = $('#ovMsfTitle');
    if (ovMsfTitle) ovMsfTitle.textContent = msfTxt;
    const ovMsfSub = $('#ovMsfSub');
    if (ovMsfSub) ovMsfSub.textContent = msf.running ? `msfconsole · منذ ${Math.round(msf.uptime || 0)} ث` : 'msfconsole غير مشغّل';
    const ovFcMsf = $('#ovFcMsf');
    if (ovFcMsf) ovFcMsf.textContent = msfTxt;
    const toolMsfBadge = $('#toolMsfBadge');
    if (toolMsfBadge) {
      toolMsfBadge.textContent = msfTxt;
      toolMsfBadge.className = 'badge ' + (msf.state === 'off' ? 'danger' : (msf.state === 'ready' || msf.state === 'session' ? 'ok' : 'warn'));
    }

    const cap = d.capture || { running: false, count: 0 };
    const ovCapTitle = $('#ovCapTitle');
    if (ovCapTitle) ovCapTitle.textContent = cap.running ? `نشط — ${cap.count} حزمة` : 'متوقف';
    const ovCapSub = $('#ovCapSub');
    if (ovCapSub) ovCapSub.textContent = cap.running ? `الواجهة ${cap.iface || '—'}` : 'جاهز للالتقاط على جسر labnet';
    const ovFcCap = $('#ovFcCap');
    if (ovFcCap) ovFcCap.textContent = cap.running ? `يلتقط ${cap.count} حزمة` : 'جاهز';
    const toolCapBadge = $('#toolCapBadge');
    if (toolCapBadge) {
      toolCapBadge.textContent = cap.running ? `يلتقط · ${cap.count}` : 'غير نشط';
      toolCapBadge.className = 'badge ' + (cap.running ? 'danger' : '');
    }

    const toolNmapBadge = $('#toolNmapBadge');
    if (toolNmapBadge) {
      toolNmapBadge.textContent = state.nmap.running ? 'فحص قيد التنفيذ...' : 'جاهز للتنفيذ';
      toolNmapBadge.className = 'badge ' + (state.nmap.running ? 'warn' : 'ok');
    }
    const ovFcNmap = $('#ovFcNmap');
    if (ovFcNmap) ovFcNmap.textContent = state.nmap.running ? 'يفحص الآن' : 'جاهز';

    // lab details
    setText('#ovIface', d.attacker && d.attacker.iface ? d.attacker.iface : '—');
    setText('#ovDocker', d.docker ? 'تعمل (ms2)' : 'متوقفة');
    const activeSvc = GVM_SERVICES.filter(s => g.services && g.services[s]);
    setText('#ovGvmServices', g.services ? `${activeSvc.length}/${GVM_SERVICES.length} نشطة` : '—');
    setText('#ovPrimaryTask', primary ? `${primary.name} · ${primary.status}` : '—');
    setText('#ovTime', d.time || '—');
    setText('#ovLabUpdated', 'تحديث ' + (d.time ? d.time.split(' ')[1] || d.time : '—'));

    // GVM panel in OpenVAS tab
    if (d.gvm) renderGvm(d.gvm);
  }

  function setSide(sel, text, cls = '') {
    const el = $(sel);
    if (!el) return;
    el.textContent = text;
    el.className = cls;
  }
  function setText(sel, text) {
    const el = $(sel);
    if (el) el.textContent = text;
  }

  /* =========================================================
     NMAP
     ========================================================= */
  async function loadPresets() {
    try {
      const d = await api('/api/nmap/presets');
      if (d && d.presets) {
        state.nmap.presets = d.presets;
        state.presetsLoaded = true;
        renderPresets();
      }
    } catch (e) {
      $('#nmapPresets').innerHTML = `<div class="panel"><div class="hint">تعذّر تحميل الفحوصات الجاهزة: ${esc(e.message)}</div></div>`;
    }
  }

  function renderPresets() {
    const wrap = $('#nmapPresets');
    if (!wrap) return;
    wrap.innerHTML = state.nmap.presets.map(p => `
      <div class="preset-card ${state.nmap.activePreset === p.id && state.nmap.running ? 'running' : ''}" data-preset="${esc(p.id)}">
        <div class="preset-head"><h3>${esc(p.title)}</h3><span class="badge info">${esc(p.eta)}</span></div>
        <p>${esc(p.desc)}</p>
        <div class="preset-cmd" dir="ltr">${esc(p.cmd)}</div>
        <div class="preset-foot">
          <span class="hint">اضغط على البطاقة للتشغيل الفوري</span>
          <button class="btn sm primary" data-run-preset="${esc(p.id)}" ${state.nmap.running ? 'disabled' : ''}>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><use href="#i-play"/></svg>تشغيل
          </button>
        </div>
      </div>`).join('');
  }

  function setNmapControls() {
    const running = state.nmap.running;
    const stop = $('#nmapStop');
    if (stop) stop.disabled = !running;
    const badge = $('#nmapState');
    if (badge) {
      badge.textContent = running ? 'قيد التنفيذ...' : 'جاهز';
      badge.className = 'badge ' + (running ? 'warn' : 'idle');
    }
    const customBtn = $('#nmapRunCustom');
    if (customBtn) customBtn.disabled = running;
    $$('#nmapPresets [data-run-preset]').forEach(b => { b.disabled = running; });
    $$('.preset-card').forEach(c => c.classList.toggle('running', running && c.dataset.preset === state.nmap.activePreset));
    const toolBadge = $('#toolNmapBadge');
    if (toolBadge) {
      toolBadge.textContent = running ? 'فحص قيد التنفيذ...' : 'جاهز للتنفيذ';
      toolBadge.className = 'badge ' + (running ? 'warn' : 'ok');
    }
    const ovFc = $('#ovFcNmap');
    if (ovFc) ovFc.textContent = running ? 'يفحص الآن' : 'جاهز';
  }

  function nmapAppendLine(line) {
    const term = $('#nmapTerminal');
    if (!term) return;
    if (line.includes('uid=0(root)')) state.nmap.sawRoot = true;
    let cls = '';
    if (/VULNERABLE|uid=0\(root\)/.test(line)) cls = 'term-line-vuln';
    else if (/^Nmap done|^\d+\/(tcp|udp)\s+open/.test(line)) cls = 'term-line-ok';
    else if (/^Starting Nmap|^Nmap scan report|^Host is up/.test(line)) cls = 'term-line-cmd';
    else if (/^\|/.test(line)) cls = 'term-line-warn';
    const span = document.createElement('span');
    if (cls) span.className = cls;
    span.textContent = line + '\n';
    term.appendChild(span);
    term.scrollTop = term.scrollHeight;
  }

  async function runNmap(payload) {
    if (state.nmap.running) { toast('هناك فحص Nmap قيد التنفيذ بالفعل', 'warn'); return; }
    try {
      const r = await post('/api/nmap/run', payload);
      if (!r || !r.ok) throw new Error((r && r.error) || 'فشل بدء الفحص');
      state.nmap.running = true;
      state.nmap.sawRoot = false;
      state.nmap.activePreset = payload.preset || null;
      state.nmap.download = null;
      const term = $('#nmapTerminal');
      term.innerHTML = '';
      const span = document.createElement('span');
      span.className = 'term-line-cmd';
      span.textContent = '$ ' + r.cmd + '\n\n';
      term.appendChild(span);
      setText('#nmapCmdLabel', r.cmd);
      const meta = $('#nmapMeta');
      if (meta) meta.textContent = `بدأ التنفيذ: ${r.cmd}`;
      const dl = $('#nmapDownload');
      if (dl) dl.classList.add('hidden');
      const portsBody = $('#nmapPortsBody');
      if (portsBody) portsBody.innerHTML = '<tr><td colspan="5" class="empty">الفحص قيد التنفيذ... ستظهر النتائج عند الانتهاء.</td></tr>';
      const pc = $('#nmapPortCount');
      if (pc) pc.textContent = '0 منفذ';
      const hosts = $('#nmapHosts');
      if (hosts) hosts.innerHTML = '';
      setNmapControls();
      renderPresets();
      startNmapStream(r.run_id, r.cmd);
    } catch (e) {
      toast(e.message || 'فشل بدء فحص Nmap', 'err');
    }
  }

  function startNmapStream(runId, cmd) {
    if (state.nmap.es) { try { state.nmap.es.close(); } catch (_) {} }
    const es = new EventSource(`/api/nmap/stream/${encodeURIComponent(runId)}`);
    state.nmap.es = es;
    es.addEventListener('line', ev => {
      try { nmapAppendLine(JSON.parse(ev.data)); } catch (_) {}
    });
    es.addEventListener('done', ev => {
      let meta = {};
      try { meta = JSON.parse(ev.data); } catch (_) {}
      finishNmap(meta);
    });
    es.onerror = () => {
      if (!state.nmap.running) return;
      // If the connection drops after the process is already done, poll history.
      setTimeout(async () => {
        if (!state.nmap.running) return;
        try {
          const h = await api('/api/nmap/history');
          if (!h.active) {
            es.close();
            state.nmap.es = null;
            state.nmap.running = false;
            setNmapControls(); renderPresets(); loadNmapHistory();
          }
        } catch (_) {}
      }, 1200);
    };
  }

  function finishNmap(meta) {
    state.nmap.running = false;
    if (state.nmap.es) { try { state.nmap.es.close(); } catch (_) {} state.nmap.es = null; }
    state.nmap.activePreset = null;
    setNmapControls();
    renderPresets();
    const rc = meta.returncode;
    let foot = `انتهى الفحص خلال ${meta.duration != null ? meta.duration : '—'} ث · رمز الخروج ${rc}`;
    if (meta.stopped) foot += ' · تم الإيقاف يدويًا';
    if (meta.file) foot += ` · حُفظ في ${meta.file}`;
    setText('#nmapMeta', foot);
    const badge = $('#nmapState');
    if (badge) {
      badge.textContent = meta.stopped ? 'متوقف' : (rc === 0 || rc === 1 ? 'اكتمل' : 'انتهى');
      badge.className = 'badge ' + (meta.stopped ? 'warn' : 'ok');
    }
    renderNmapMeta(meta);
    if (meta.file) {
      const name = String(meta.file).split('/').pop();
      const dl = $('#nmapDownload');
      if (dl) { dl.href = `/api/nmap/file/${encodeURIComponent(name)}`; dl.classList.remove('hidden'); }
      state.nmap.download = dl ? dl.href : null;
    }
    if (state.nmap.sawRoot) toast('Nmap NSE أكّد الاستغلال: uid=0(root) على المنفذ 21', 'ok', 5200);
    else if (!meta.stopped && !state.nmap.sawRoot) toast('اكتمل فحص Nmap — النتائج محدّثة', 'ok');
    loadNmapHistory();
  }

  function renderNmapMeta(meta) {
    const hosts = meta.hosts || [];
    const ports = meta.ports || [];
    const hostWrap = $('#nmapHosts');
    if (hostWrap) {
      hostWrap.innerHTML = hosts.length
        ? hosts.map(h => `<span class="host-chip">${esc(h.ip)}${h.name ? ' · ' + esc(h.name) : ''}</span>`).join('')
        : '<span class="hint">لم يُكتشف مضيفون في هذه المخرجات.</span>';
    }
    const pc = $('#nmapPortCount');
    if (pc) pc.textContent = `${ports.length} منفذ`;
    const body = $('#nmapPortsBody');
    if (!body) return;
    if (!ports.length) {
      body.innerHTML = '<tr><td colspan="5" class="empty">لم تُستخرج منافذ مفتوحة من هذا الفحص (قد يكون فحص اكتشاف مضيفين أو لم يفتح شيء).</td></tr>';
      return;
    }
    body.innerHTML = ports.map(p => `
      <tr>
        <td class="num">${esc(p.port)}/${esc(p.proto)}</td>
        <td class="ltr">${esc(p.proto)}</td>
        <td><span class="badge ${p.state === 'open' ? 'ok' : 'warn'}">${esc(p.state)}</span></td>
        <td class="ltr">${esc(p.service || '—')}</td>
        <td class="ltr" style="white-space:normal">${esc(p.version || '—')}</td>
      </tr>`).join('');
  }

  async function loadNmapHistory() {
    try {
      const d = await api('/api/nmap/history');
      const el = $('#nmapHistory');
      if (!el) return;
      if (!d.runs || !d.runs.length) { el.innerHTML = '<div class="empty">لا يوجد سجل بعد — شغّل أول فحص Nmap.</div>'; return; }
      el.innerHTML = d.runs.map(r => `
        <div class="history-item">
          <a href="${esc(r.url)}" target="_blank" rel="noopener">${esc(r.name)}</a>
          <small>${esc(r.mtime)} · ${fmtSize(r.size)}</small>
        </div>`).join('');
    } catch (e) {
      const el = $('#nmapHistory');
      if (el) el.innerHTML = `<div class="empty">تعذّر تحميل السجل: ${esc(e.message)}</div>`;
    }
  }

  /* =========================================================
     WIRESHARK / CAPTURE
     ========================================================= */
  function updateCaptureControls() {
    const running = state.cap.running;
    const startBtn = $('#btnCapStart');
    const stopBtn = $('#btnCapStop');
    if (startBtn) startBtn.disabled = running || state.cap.starting;
    if (stopBtn) stopBtn.disabled = !running || state.cap.stopping;
    const badge = $('#capStatusBadge');
    if (badge) {
      badge.textContent = running ? 'يلتقط الآن' : (state.cap.starting ? 'جارٍ البدء...' : (state.cap.stopping ? 'جارٍ التحليل...' : 'متوقف'));
      badge.className = 'badge ' + (running ? 'danger' : (state.cap.starting || state.cap.stopping ? 'warn' : 'idle'));
    }
    const rec = $('#capRecDot');
    if (rec) rec.classList.toggle('on', running);
    const ind = $('#liveInd');
    if (ind) ind.classList.toggle('on', running);
    setText('#capIface', state.cap.iface || '—');
    setText('#capIfaceBadge', state.cap.iface || '—');
    setText('#capElapsed', `${(state.cap.elapsed || 0).toFixed(1)} ث`);
    setText('#capCount', String(state.cap.total || 0));
    const meta = $('#livePacketsMeta');
    if (meta) meta.textContent = `${state.cap.total || 0} حزمة`;
    const toolBadge = $('#toolCapBadge');
    if (toolBadge) {
      toolBadge.textContent = running ? `يلتقط · ${state.cap.total || 0}` : 'غير نشط';
      toolBadge.className = 'badge ' + (running ? 'danger' : '');
    }
    const hint = $('#capHint');
    if (hint) {
      if (running) hint.textContent = `tshark يلتقط على ${state.cap.iface || '—'} — أرسل حركة من مولّد الحركة ثم أوقف التحليل.`;
      else if (state.cap.pcap && state.cap.analysis) hint.textContent = `آخر ملف محفوظ: ${state.cap.pcap}`;
      else hint.textContent = 'التقاط tshark حقيقي على جسر labnet — يُحفظ ملف PCAP تلقائيًا عند الإيقاف.';
    }
  }

  function resetPacketsTable(msg) {
    const body = $('#livePacketsBody');
    if (!body) return;
    state.cap.packetEls = [];
    body.innerHTML = `<tr><td colspan="7" class="empty">${esc(msg || 'ابدأ الالتقاط ثم ولّد حركة حقيقية لتظهر الحزم هنا لحظيًا.')}</td></tr>`;
  }

  function appendPacketRows(rows) {
    if (!rows || !rows.length) return;
    const body = $('#livePacketsBody');
    if (!body) return;
    if (!state.cap.packetEls.length) body.innerHTML = '';
    const frag = document.createDocumentFragment();
    for (const r of rows) {
      const tr = document.createElement('tr');
      const pcls = protoClass(r.proto);
      tr.innerHTML = `
        <td class="num">${esc(r.no)}</td>
        <td class="num" dir="ltr">${esc(fmtRelTime(r.time))}</td>
        <td class="ltr">${esc(r.src || '')}</td>
        <td class="ltr">${esc(r.dst || '')}</td>
        <td class="proto-cell"><span class="proto-badge ${pcls}">${esc(r.proto || '')}</span></td>
        <td class="num">${esc(r.len)}</td>
        <td class="info-cell">${esc(r.info || '')}</td>`;
      frag.appendChild(tr);
      state.cap.packetEls.push(tr);
    }
    body.appendChild(frag);
    while (state.cap.packetEls.length > 320) {
      const old = state.cap.packetEls.shift();
      if (old && old.parentNode) old.parentNode.removeChild(old);
    }
    const wrap = body.closest('.table-wrap');
    if (wrap) wrap.scrollTop = wrap.scrollHeight;
  }

  async function syncCaptureInitial() {
    try {
      const st = await api('/api/capture/state?since=0');
      state.cap.running = !!st.running;
      state.cap.iface = st.iface || null;
      state.cap.elapsed = st.elapsed || 0;
      state.cap.total = st.total || 0;
      state.cap.pcap = st.pcap || null;
      if (st.running) {
        state.cap.since = 0;
        state.cap.packetEls = [];
        const body = $('#livePacketsBody');
        if (body) body.innerHTML = '';
        appendPacketRows(st.rows || []);
        state.cap.since = st.total || 0;
        if (!state.cap.packetEls.length) resetPacketsTable('الالتقاط جارٍ... بانتظار الحزم.');
      } else if (st.analysis && !st.analysis.error) {
        renderAnalysis(st.analysis);
      }
      updateCaptureControls();
    } catch (e) {
      updateCaptureControls();
    }
  }

  async function captureTick() {
    if (!state.cap.running || state.cap.polling) return;
    state.cap.polling = true;
    try {
      const st = await api(`/api/capture/state?since=${state.cap.since}`);
      state.cap.elapsed = st.elapsed || 0;
      state.cap.total = st.total || 0;
      state.cap.iface = st.iface || state.cap.iface;
      state.cap.pcap = st.pcap || state.cap.pcap;
      if (st.total < state.cap.since) {
        // server buffer was reset (new capture)
        state.cap.since = 0;
        state.cap.packetEls = [];
      }
      if (st.rows && st.rows.length) {
        appendPacketRows(st.rows);
        state.cap.since = st.total;
      }
      if (!st.running) {
        state.cap.running = false;
        updateCaptureControls();
        if (st.analysis && !st.analysis.error) renderAnalysis(st.analysis);
      } else {
        updateCaptureControls();
      }
    } catch (e) {
      // silent poll error
    } finally {
      state.cap.polling = false;
    }
  }

  async function startCapture() {
    if (state.cap.running || state.cap.starting) return;
    state.cap.starting = true;
    updateCaptureControls();
    try {
      const r = await post('/api/capture/start');
      if (!r || !r.ok) throw new Error((r && r.error) || 'فشل بدء الالتقاط');
      state.cap.running = true;
      state.cap.starting = false;
      state.cap.since = 0;
      state.cap.total = 0;
      state.cap.elapsed = 0;
      state.cap.pcap = r.pcap || null;
      state.cap.iface = r.iface || state.cap.iface;
      state.cap.analysis = null;
      resetPacketsTable('الالتقاط جارٍ... بانتظار الحزم.');
      const an = $('#captureAnalysis');
      if (an) an.classList.add('hidden');
      updateCaptureControls();
      toast(r.message || 'بدأ الالتقاط الحيّ', 'ok');
      setTimeout(captureTick, 250);
    } catch (e) {
      state.cap.starting = false;
      updateCaptureControls();
      toast(e.message || 'فشل بدء الالتقاط', 'err', 6000);
    }
  }

  async function stopCapture() {
    if (!state.cap.running || state.cap.stopping) return;
    state.cap.stopping = true;
    updateCaptureControls();
    try {
      const an = await post('/api/capture/stop');
      state.cap.running = false;
      state.cap.stopping = false;
      updateCaptureControls();
      if (an && an.ok && !an.error) {
        // Pull any final live rows recorded just before shutdown so the live
        // table count matches what actually crossed the interface.
        try {
          const st = await api(`/api/capture/state?since=${state.cap.since}`);
          if (st.rows && st.rows.length) {
            appendPacketRows(st.rows);
            state.cap.since = st.total || (state.cap.since + st.rows.length);
            if (st.total != null) state.cap.total = st.total;
            updateCaptureControls();
          }
        } catch (_) {}
        renderAnalysis(an);
        toast(`تم إيقاف الالتقاط وتحليل الملف — ${an.packets || 0} حزمة`, 'ok');
      } else {
        toast((an && an.error) || 'تم الإيقاف بدون ملف التقاط', 'warn');
      }
      loadCaptureHistory();
      captureTick();
    } catch (e) {
      state.cap.stopping = false;
      updateCaptureControls();
      toast(e.message || 'فشل إيقاف الالتقاط', 'err', 6000);
    }
  }

  async function generateTraffic(kind, btn) {
    if (btn) btn.classList.add('busy');
    const log = $('#trafficLog');
    const appendLog = (line) => {
      if (!log) return;
      if (log.querySelector('.term-muted')) log.innerHTML = '';
      log.textContent += (log.textContent ? '\n' : '') + line;
      log.scrollTop = log.scrollHeight;
    };
    appendLog(`[${new Date().toLocaleTimeString('en-GB', { hour12: false })}] → ${kind} ...`);
    try {
      const r = await post(`/api/traffic/${kind}`);
      if (!r || !r.ok) throw new Error((r && r.error) || 'فشل توليد الحركة');
      const msg = r.message || r.log || 'تم إرسال الحركة الحقيقية';
      appendLog(`[✓] ${msg}`);
      if (!state.cap.running) toast('تم توليد الحركة — لكن الالتقاط غير نشط حاليًا', 'warn');
      else toast(msg, 'ok', 3200);
      if (state.tab === 'wireshark' && state.cap.running) setTimeout(captureTick, 350);
      if (kind === 'ftp' || kind === 'telnet' || kind === 'http') {
        // traffic itself is what matters; poll soon to show packets
      }
    } catch (e) {
      appendLog(`[✗] ${e.message}`);
      toast(e.message || 'فشل توليد الحركة', 'err');
    } finally {
      if (btn) btn.classList.remove('busy');
    }
  }

  async function openWiresharkGui() {
    try {
      const r = await post('/api/wireshark/gui');
      if (!r || !r.ok) throw new Error((r && r.error) || 'فشل فتح Wireshark');
      toast(r.message || 'تم فتح واجهة Wireshark الرسومية', 'ok');
    } catch (e) {
      toast(e.message || 'فشل فتح واجهة Wireshark الرسومية', 'err', 6000);
    }
  }

  async function loadCaptureHistory() {
    try {
      const d = await api('/api/capture/history');
      const el = $('#captureHistory');
      if (!el) return;
      const items = (d.live || []).map(f => `
        <div class="history-item">
          <a href="${esc(f.url)}" target="_blank" rel="noopener">${esc(f.name)}</a>
          <small>${esc(f.mtime)} · ${fmtSize(f.size)}</small>
        </div>`);
      if (d.original && d.original.url) {
        items.push(`<div class="history-item"><a href="${esc(d.original.url)}" target="_blank" rel="noopener">${esc(d.original.name)} <span class="badge ghost">الأصلي</span></a><small>${fmtSize(d.original.size)}</small></div>`);
      }
      el.innerHTML = items.length ? items.join('') : '<div class="empty">لا توجد ملفات التقاط بعد.</div>';
    } catch (e) {
      const el = $('#captureHistory');
      if (el) el.innerHTML = `<div class="empty">تعذّر تحميل الملفات: ${esc(e.message)}</div>`;
    }
  }

  function renderAnalysis(an) {
    if (!an) return;
    state.cap.analysis = an;
    state.cap.iface = an.iface || state.cap.iface;
    const wrap = $('#captureAnalysis');
    if (!wrap) return;
    wrap.classList.remove('hidden');
    setText('#capFileBadge', `${an.file || '—'} · ${fmtSize(an.size || 0)}`);
    const note = $('#livePacketsNote');
    if (note && an.packets != null) {
      const liveN = an.live_rows != null ? an.live_rows : (state.cap.total || 0);
      note.textContent = (liveN && liveN !== an.packets)
        ? `جدول البث المباشر سجّل ${liveN} صفًا أثناء الالتقاط؛ العدد النهائي المعتمد هو ${an.packets} حزمة من ملف PCAP المحفوظ (التحليل أدناه).`
        : `تم حفظ ${an.packets || 0} حزمة في ملف PCAP — التحليل الكامل أدناه.`;
    }
    const dl = $('#capPcapDownload');
    if (dl && an.file) dl.href = `/api/pcap/${encodeURIComponent(an.file)}`;

    const stats = [
      { label: 'عدد الحزم', value: String(an.packets || 0), sub: 'packets captured' },
      { label: 'مدة الالتقاط', value: an.duration || '—', sub: 'capture duration' },
      { label: 'حجم الملف', value: fmtSize(an.size || 0), sub: (an.file || '').slice(0, 18) },
      { label: 'محادثات TCP / Streams', value: String((an.streams || []).length), sub: an.iface || '—' },
    ];
    const statsHtml = stats.map(s => `
      <div class="stat-card">
        <div class="stat-body">
          <small>${esc(s.label)}</small>
          <b dir="ltr">${esc(s.value)}</b>
          <span dir="ltr">${esc(s.sub)}</span>
        </div>
      </div>`).join('');
    const statsWrap = $('#capStats');
    if (statsWrap) statsWrap.innerHTML = statsHtml;

    // protocols
    const protos = an.protocols || [];
    const maxFrames = Math.max(1, ...protos.map(p => p.frames || 0));
    const protoWrap = $('#capProtocols');
    if (protoWrap) {
      protoWrap.innerHTML = protos.length ? protos.slice(0, 10).map(p => {
        const pct = Math.max(3, Math.round((p.frames / maxFrames) * 100));
        return `<div class="bar-row">
          <div class="bar-label"><b dir="ltr">${esc(p.name)}</b><span dir="ltr">${esc(p.frames)} frames · ${fmtSize(p.bytes)}</span></div>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
        </div>`;
      }).join('') : '<div class="empty">لا توجد بروتوكولات مستخرجة.</div>';
    }

    // secrets
    const secrets = $('#capSecrets');
    if (secrets) {
      const ftp = an.ftp || [];
      const telnet = (an.telnet || []).filter(x => /[A-Za-z0-9]{2,}/.test(x.text || '') && !/^[\x00-\x1f#']+$/.test(x.text || ''));
      const http = an.http || [];
      let html = '';
      html += `<div class="secrets-block"><h4>FTP — الأوامر المكتشفة <span>${ftp.length} أمر</span></h4>`;
      if (ftp.length) {
        html += ftp.map(f => {
          const hot = f.cmd === 'USER' || f.cmd === 'PASS';
          return `<div class="secret-line">#${esc(f.frame)} ${esc(f.src)} → ${esc(f.dst)} ${hot ? '<b>' + esc(f.cmd) + '</b>' : esc(f.cmd)} ${esc(f.arg || '')}</div>`;
        }).join('');
      } else html += '<div class="hint">لم تظهر أوامر FTP في هذا الالتقاط.</div>';
      html += '</div>';

      html += `<div class="secrets-block"><h4>Telnet — البيانات الصريحة <span>${telnet.length} رسالة</span></h4>`;
      if (telnet.length) {
        html += telnet.map(t => `<div class="secret-line">#${esc(t.frame)} ${esc(t.src)} → ${esc(t.dst)} <b>${esc(t.text)}</b></div>`).join('');
      } else html += '<div class="hint">لم تظهر بيانات Telnet قابلة للقراءة.</div>';
      html += '</div>';

      html += `<div class="secrets-block"><h4>HTTP — الطلبات <span>${http.length} طلب</span></h4>`;
      if (http.length) {
        html += http.map(h => `<div class="secret-line">#${esc(h.frame)} <b>${esc(h.method)}</b> http://${esc(h.host || '')}${esc(h.uri || '')} <span class="ok">${esc(h.ua || '')}</span></div>`).join('');
      } else html += '<div class="hint">لم تظهر طلبات HTTP.</div>';
      html += '</div>';
      secrets.innerHTML = html;
    }

    // conversations
    const conv = $('#capConv');
    if (conv) conv.textContent = an.conv || 'لا توجد محادثات.';

    // follow stream select
    const sel = $('#followStream');
    if (sel) {
      const streams = an.streams || [];
      sel.innerHTML = streams.length
        ? streams.map(s => `<option value="${esc(s)}">Stream ${esc(s)}</option>`).join('')
        : '<option value="">لا توجد streams</option>';
      if (streams.length) sel.value = String(streams[0]);
    }
    const followOut = $('#followOut');
    if (followOut) followOut.textContent = 'اختر رقم stream ثم اضغط «استخراج المحادثة».';

    // auto-run current filter on the new pcap
    const flt = ($('#filterInput') && $('#filterInput').value) || 'ftp.request.command';
    applyCaptureFilter(flt, true);
  }

  async function followStream() {
    const an = state.cap.analysis;
    if (!an || !an.file) { toast('لا يوجد ملف PCAP محفوظ بعد', 'warn'); return; }
    const sel = $('#followStream');
    const stream = sel ? sel.value : '';
    if (stream === '') { toast('لا توجد streams لاستخراجها', 'warn'); return; }
    const out = $('#followOut');
    if (out) out.textContent = 'جارٍ استخراج المحادثة...';
    try {
      const r = await post('/api/capture/follow', { stream: Number(stream), file: an.file });
      if (!r || !r.ok) throw new Error((r && r.error) || 'فشل استخراج المحادثة');
      if (out) out.textContent = r.text || '(المحادثة فارغة)';
      out.scrollTop = 0;
    } catch (e) {
      if (out) out.textContent = 'خطأ: ' + e.message;
      toast(e.message || 'فشل استخراج المحادثة', 'err');
    }
  }

  async function applyCaptureFilter(flt, silent) {
    const an = state.cap.analysis;
    if (!an || !an.file) return;
    const meta = $('#filterResultMeta');
    const body = $('#filterBody');
    if (meta) meta.textContent = 'جارٍ تطبيق الفلتر...';
    try {
      const r = await post('/api/capture/filter', { filter: flt || '', file: an.file });
      if (!r || !r.ok) throw new Error((r && r.error) || 'فشل تطبيق الفلتر');
      const rows = r.rows || [];
      if (meta) meta.textContent = `الفلتر: ${flt || '(بدون)'} — ${r.total} حزمة مطابقة` + (rows.length > 100 ? ` (عرض أول 100)` : '');
      if (!body) return;
      if (!rows.length) { body.innerHTML = '<tr><td colspan="5" class="empty">لا توجد حزم مطابقة للفلتر.</td></tr>'; return; }
      body.innerHTML = rows.slice(0, 100).map(x => `
        <tr>
          <td class="num">${esc(x.no)}</td>
          <td class="ltr">${esc(x.src || '')}</td>
          <td class="ltr">${esc(x.dst || '')}</td>
          <td class="proto-cell"><span class="proto-badge ${protoClass(x.proto)}">${esc(x.proto || '')}</span></td>
          <td class="info-cell">${esc(x.info || '')}</td>
        </tr>`).join('');
    } catch (e) {
      if (meta) meta.textContent = 'خطأ في الفلتر: ' + e.message;
      if (body) body.innerHTML = `<tr><td colspan="5" class="empty">${esc(e.message)}</td></tr>`;
      if (!silent) toast(e.message || 'فشل تطبيق الفلتر', 'err');
    }
  }

  /* =========================================================
     OPENVAS / GVM
     ========================================================= */
  async function refreshOpenVasStatus() {
    try {
      const d = await api('/api/openvas/status');
      renderGvm(d);
    } catch (e) {
      const badge = $('#gvmOkBadge');
      if (badge) { badge.textContent = 'تعذّر الاتصال'; badge.className = 'badge danger'; }
    }
  }

  function renderGvm(g) {
    if (!g) return;
    state.lastGvm = g;
    const ok = !!g.ok;
    const ob = $('#gvmOkBadge');
    if (ob) {
      ob.textContent = ok ? 'متصل عبر GMP' : (g.error || 'غير جاهز');
      ob.className = 'badge ' + (ok ? 'ok' : 'danger');
    }
    const svcWrap = $('#gvmServices');
    if (svcWrap && g.services) {
      svcWrap.innerHTML = GVM_SERVICES.map(s => {
        const active = !!g.services[s];
        return `<div class="svc-pill"><b><span class="dot ${active ? '' : 'off'}"></span>${esc(s)}</b><span>${active ? 'active' : 'inactive'}</span></div>`;
      }).join('');
    }
    const primary = g.primary || null;
    const pi = $('#gvmPrimaryInfo');
    if (pi) {
      if (!primary) {
        pi.innerHTML = '<div><span>المهمة الأساسية</span><b>—</b></div><div><span>الحالة</span><b>—</b></div>';
      } else {
        const lr = primary.last_report || {};
        const counts = lr.counts || {};
        pi.innerHTML = `
          <div><span>المهمة الأساسية</span><b>${esc(primary.name)}</b></div>
          <div><span>الحالة</span><b class="${statusClass(primary.status) === 'ok' ? 'ok' : ''}">${esc(primary.status)}</b></div>
          <div><span>آخر تقرير</span><b dir="ltr">${esc(lr.id ? lr.id.slice(0, 8) + '…' : '—')}</b></div>
          <div><span>النتائج</span><b dir="ltr">${esc(lr.total || 0)} total · ${esc(counts.critical || 0)} critical · ${esc(counts.high || 0)} high</b></div>
          <div><span>مدة الفحص</span><b>${esc(lr.duration || '—')}</b></div>`;
      }
    }

    const demo = g.demo || null;
    const active = !!demo && ACTIVE_TASK_STATES.includes(demo.status);
    const b = $('#liveScanStatus');
    if (b) {
      if (!demo) { b.textContent = 'لم يبدأ'; b.className = 'badge idle'; }
      else { b.textContent = demo.status; b.className = 'badge ' + statusClass(demo.status); }
    }
    const info = $('#liveScanInfo');
    if (info) {
      if (!demo) {
        info.innerHTML = `
          <div><span>المهمة</span><b>لم تُنشأ بعد</b></div>
          <div><span>الحالة</span><b>—</b></div>
          <div><span>التقدّم</span><b>—</b></div>
          <div><span>عدد التقارير</span><b>0</b></div>`;
      } else {
        const prog = demo.progress != null ? demo.progress : -1;
        const progTxt = prog >= 0 ? `${prog}%` : (demo.status === 'Done' ? 'مكتمل' : '—');
        const lr = demo.last_report || {};
        info.innerHTML = `
          <div><span>المهمة</span><b>${esc(demo.name)} <span class="mono" style="color:#64748b;font-size:10px">${esc((demo.id || '').slice(0, 8))}</span></b></div>
          <div><span>الحالة</span><b class="${statusClass(demo.status) === 'ok' ? 'ok' : (statusClass(demo.status) === 'warn' ? 'warn' : '')}">${esc(demo.status)}</b></div>
          <div><span>التقدّم</span><b dir="ltr">${esc(progTxt)}</b></div>
          <div><span>عدد التقارير</span><b>${esc(demo.report_count != null ? demo.report_count : 0)}${lr && lr.total ? ` · آخر تقرير: ${esc(lr.total)} نتيجة` : ''}</b></div>`;
      }
    }
    const bar = $('#liveScanBar');
    if (bar) {
      let pct = 0;
      if (demo) {
        if (demo.progress >= 0) pct = Math.min(100, demo.progress);
        else if (demo.status === 'Done') pct = 100;
        else if (active) pct = 8;
      }
      bar.style.width = pct + '%';
      bar.classList.toggle('running', active);
    }
    const startBtn = $('#btnOvStart');
    const stopBtn = $('#btnOvStop');
    if (startBtn) {
      startBtn.disabled = active || state.ov.starting;
      startBtn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><use href="#i-play"/></svg>${state.ov.starting ? 'جارٍ الإرسال...' : (demo && !active ? 'بدء فحص جديد' : 'بدء فحص OpenVAS حيّ')}`;
    }
    if (stopBtn) stopBtn.disabled = !active || state.ov.stopping;
    const note = $('#liveScanNote');
    if (note) {
      if (active && (demo.status === 'Requested' || demo.status === 'Queued')) {
        note.textContent = 'تم إرسال الطلب إلى GVM — بانتظار المجدول ليبدأ الفحص الفعلي (قد يستغرق ~20–30 ثانية). لا تغلق الصفحة؛ الحالة تتحدّث تلقائيًا.';
      } else if (active && demo.status === 'Running') {
        note.textContent = 'الفحص الحقيقي قيد التنفيذ الآن على 172.28.0.10 عبر ospd-openvas. التقدّم يُقرأ مباشرة من GVM.';
      } else if (active && demo.status === 'Stop Requested') {
        note.textContent = 'تم إرسال طلب الإيقاف إلى GVM — جارٍ إنهاء الفحص.';
      } else if (demo && demo.status === 'Stopped') {
        note.textContent = 'الفحص متوقف. يمكنك بدء فحص جديد في أي وقت، أو استعراض نتائج التقرير المكتمل أدناه.';
      } else {
        note.textContent = 'ملاحظة: الفحص الحقيقي «Full and fast» استغرق في المعمل 41 دقيقة؛ يمكن إيقافه أثناء العرض بعد ظهور حالة Running. بدء الفحص قد يتأخر ~20–30 ثانية حتى يلتقطه مجدول GVM.';
      }
    }
    setOpenVasFastPoll(active);
  }

  function setOpenVasFastPoll(on) {
    if (on && !state.ov.fastTimer) {
      state.ov.fastTimer = setInterval(async () => {
        if (state.tab !== 'openvas' && state.ov.fastTimer) {
          // still poll while a live scan is active so overview stays right
        }
        try {
          const d = await api('/api/openvas/status');
          renderGvm(d);
        } catch (_) {}
      }, 2200);
    } else if (!on && state.ov.fastTimer) {
      clearInterval(state.ov.fastTimer);
      state.ov.fastTimer = null;
    }
  }

  async function startOpenVasScan() {
    if (state.ov.starting) return;
    state.ov.starting = true;
    if (state.lastGvm) renderGvm(state.lastGvm);
    else { const sb = $('#btnOvStart'); if (sb) sb.disabled = true; }
    try {
      const r = await post('/api/openvas/scan/start');
      if (!r || !r.ok) throw new Error((r && r.error) || 'فشل بدء الفحص');
      toast(r.message || 'تم إرسال الفحص الحقيقي إلى GVM', 'ok', 5200);
      await refreshOpenVasStatus();
    } catch (e) {
      toast(e.message || 'فشل بدء فحص OpenVAS', 'err', 6500);
    } finally {
      state.ov.starting = false;
      await refreshOpenVasStatus();
    }
  }

  async function stopOpenVasScan() {
    if (state.ov.stopping) return;
    state.ov.stopping = true;
    updateOpenVasButtonsOnly();
    try {
      const r = await post('/api/openvas/scan/stop');
      if (!r || !r.ok) throw new Error((r && r.error) || 'فشل إيقاف الفحص');
      toast(r.message || 'تم إيقاف الفحص', 'ok', 5000);
    } catch (e) {
      toast(e.message || 'فشل إيقاف فحص OpenVAS', 'err', 6000);
    } finally {
      state.ov.stopping = false;
      await refreshOpenVasStatus();
    }
  }

  function updateOpenVasButtonsOnly() {
    const startBtn = $('#btnOvStart');
    const stopBtn = $('#btnOvStop');
    if (startBtn && state.ov.starting) startBtn.disabled = true;
    if (stopBtn) stopBtn.disabled = state.ov.stopping;
  }

  async function loadOpenVasResults(force) {
    if (state.ov.loading) return;
    state.ov.loading = true;
    const body = $('#ovResultsBody');
    if (body && !state.ov.results) body.innerHTML = '<tr><td colspan="7" class="empty">جارٍ قراءة التقرير الحقيقي من GVM عبر GMP...</td></tr>';
    const badge = $('#ovLoadedBadge');
    if (badge) { badge.textContent = 'جارٍ القراءة...'; badge.className = 'badge warn'; }
    try {
      const d = await api('/api/openvas/results' + (force ? '?force=1' : ''));
      if (!d || !d.ok) throw new Error((d && d.error) || 'فشل جلب النتائج');
      state.ov.results = d;
      state.ov.loaded = true;
      state.ov.loading = false;
      state.ov.filter = 'all';
      renderOpenVasResults();
      const b = $('#ovLoadedBadge');
      if (b) { b.textContent = 'مقروء الآن من GVM'; b.className = 'badge ok'; }
    } catch (e) {
      state.ov.loading = false;
      if (badge) { badge.textContent = 'خطأ في القراءة'; badge.className = 'badge danger'; }
      if (body) body.innerHTML = `<tr><td colspan="7" class="empty">${esc(e.message || 'فشل قراءة التقرير')}</td></tr>`;
      toast(e.message || 'فشل تحميل نتائج OpenVAS', 'err', 6000);
    }
  }

  function renderOpenVasResults() {
    const d = state.ov.results;
    if (!d) return;
    const counts = d.counts || {};
    const total = d.total || 0;
    setText('#ovTotalTitle', `${total} نتيجة`);
    const task = d.task || {};
    setText('#ovReportMeta', `المهمة: ${task.name || 'CyberLab - Full and Fast'} · ${fmtIso(d.scan_start)} → ${fmtIso(d.scan_end)}`);
    const order = ['critical', 'high', 'medium', 'low', 'log'];
    const summary = $('#ovSummary');
    if (summary) {
      summary.innerHTML = order.map(k => `
        <div class="sev-card ${k}">
          <span>${SEV_LABELS[k]}</span>
          <b>${esc(counts[k] || 0)}</b>
          <small>${k.toUpperCase()}</small>
        </div>`).join('');
    }
    const filterWrap = $('#ovFilter');
    if (filterWrap) {
      const loaded = d.results || [];
      const fcounts = {};
      for (const x of loaded) fcounts[x.severity] = (fcounts[x.severity] || 0) + 1;
      let html = `<button class="sev-btn ${state.ov.filter === 'all' ? 'active' : ''}" data-sev="all">الكل (${loaded.length})</button>`;
      html += order.filter(k => (fcounts[k] || 0) > 0).map(k => (
        `<button class="sev-btn ${state.ov.filter === k ? 'active' : ''}" data-sev="${k}">${SEV_LABELS[k]} (${fcounts[k]})</button>`
      )).join('');
      filterWrap.innerHTML = html;
    }
    renderOpenVasTable();
  }

  function renderOpenVasTable() {
    const d = state.ov.results;
    if (!d) return;
    const body = $('#ovResultsBody');
    const meta = $('#ovResultMeta');
    const results = d.results || [];
    const filter = state.ov.filter || 'all';
    const q = (state.ov.search || '').trim().toLowerCase();
    const filtered = results.filter(x => {
      if (filter !== 'all' && x.severity !== filter) return false;
      if (!q) return true;
      return [x.name, x.cve, x.port, x.family, x.summary].some(v => String(v || '').toLowerCase().includes(q));
    });
    if (meta) {
      meta.textContent = `الجدول يعرض ${filtered.length} من أصل ${results.length} نتيجة فريدة مستخرجة من تقرير GVM (إجمالي نتائج التقرير: ${d.total}) — مرتّبة حسب CVSS من الأعلى إلى الأدنى.`;
    }
    if (!body) return;
    if (!filtered.length) {
      body.innerHTML = '<tr><td colspan="7" class="empty">لا توجد نتائج مطابقة للفلتر أو البحث.</td></tr>';
      return;
    }
    body.innerHTML = filtered.map(x => {
      const sum = String(x.summary || '');
      const shortSum = sum.length > 180 ? sum.slice(0, 180) + '…' : sum;
      return `<tr>
        <td><span class="sev-badge ${esc(x.severity)}">${SEV_LABELS[x.severity] || esc(x.severity)}</span></td>
        <td><span class="cvss-val ${esc(x.severity)}" dir="ltr">${Number(x.cvss || 0).toFixed(1)}</span></td>
        <td class="name-cell">${esc(x.name)}</td>
        <td class="ltr">${esc(x.cve || '—')}</td>
        <td class="ltr">${esc(x.port || '—')}</td>
        <td class="ltr" style="white-space:normal">${esc(x.family || '—')}</td>
        <td class="summary-cell" title="${esc(sum)}">${esc(shortSum || '—')}</td>
      </tr>`;
    }).join('');
  }

  /* =========================================================
     METASPLOIT
     ========================================================= */
  function msfStateText(st) {
    if (!st || !st.running) return 'متوقف';
    if (st.demo_running) return 'السيناريو قيد التنفيذ';
    if (st.state === 'booting') return 'جارٍ الإقلاع...';
    if (st.state === 'ready') return 'جاهز';
    if (st.state === 'session') return 'جلسة root مفتوحة';
    if (st.state === 'demo') return 'السيناريو قيد التنفيذ';
    return st.state || '—';
  }

  async function refreshMsfStatus() {
    try {
      const st = await api('/api/msf/status');
      state.msf.status = st;
      renderMsfStatus(st);
    } catch (e) {
      const b = $('#msfStateBadge');
      if (b) { b.textContent = 'تعذّر الاتصال'; b.className = 'badge danger'; }
    }
  }

  function renderMsfStatus(st) {
    if (!st) return;
    state.msf.status = st;
    const txt = msfStateText(st);
    const cls = !st.running ? 'badge danger'
      : st.demo_running ? 'badge violet'
      : st.state === 'booting' ? 'badge warn'
      : (st.state === 'ready' || st.state === 'session') ? 'badge ok'
      : 'badge warn';
    const badge = $('#msfStateBadge');
    if (badge) { badge.textContent = txt; badge.className = cls; }
    const tstate = $('#msfTermState');
    if (tstate) { tstate.textContent = txt; tstate.className = cls; }
    setText('#msfUptime', `${Math.round(st.uptime || 0)} ث`);

    const demoBtn = $('#btnMsfDemo');
    if (demoBtn) {
      demoBtn.disabled = !!st.demo_running;
      demoBtn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><use href="#i-bolt"/></svg>${st.demo_running ? 'السيناريو يعمل الآن...' : 'تشغيل السيناريو الكامل'}`;
    }
    const startBtn = $('#btnMsfStart');
    if (startBtn) startBtn.classList.toggle('hidden', !!st.running);
    const canInput = !!st.running && st.state !== 'booting' && !st.demo_running;
    const input = $('#msfInput');
    const send = $('#msfSend');
    if (input) {
      input.disabled = !canInput;
      if (!st.running) input.placeholder = 'msfconsole غير مشغّل — اضغط «بدء msfconsole»';
      else if (st.state === 'booting') input.placeholder = 'انتظر إقلاع msfconsole...';
      else if (st.demo_running) input.placeholder = 'انتظر انتهاء السيناريو الموجّه...';
      else if (st.state === 'session') input.placeholder = 'اكتب أمرًا داخل جلسة root...';
      else input.placeholder = 'اكتب أمرًا داخل msfconsole...';
    }
    if (send) send.disabled = !canInput || state.msf.sending;
    const foot = $('#msfFoot');
    if (foot) {
      if (!st.running) foot.textContent = 'جلسة msfconsole متوقفة — يمكن تشغيلها من الزر أعلاه.';
      else if (st.demo_running) foot.textContent = 'السيناريو الموجّه ينفّذ الأوامر فعليًا داخل msfconsole...';
      else if (st.state === 'session') foot.textContent = 'أنت الآن داخل جلسة shell حقيقية على الهدف — اكتب أي أمر أو استخدم الأوامر السريعة.';
      else if (st.state === 'ready') foot.textContent = 'msfconsole جاهز — اكتب أوامرك مباشرة أو شغّل السيناريو الموجّه.';
      else foot.textContent = 'الطرفية متصلة ببثّ حيّ من msfconsole — كل ما يظهر هنا مخرجات حقيقية.';
    }
    // disable quick commands when cannot input
    $$('.msf-cmd').forEach(b => { b.disabled = !canInput; b.style.opacity = canInput ? '1' : '.45'; });
  }

  function resetMsfTerminal(placeholder) {
    const term = $('#msfTerminal');
    if (!term) return;
    state.msf.text = '';
    term.innerHTML = `<span class="term-muted">${esc(placeholder || 'جارٍ الاتصال بجلسة msfconsole...')}</span>`;
    updateMsfScenario();
  }

  function updateMsfScenario() {
    const text = state.msf.text || '';
    const st = state.msf.status || {};
    const s1 = /use exploit\/multi\/samba\/usermap_script/.test(text);
    const s2 = /PAYLOAD => cmd\/unix\/reverse/.test(text);
    const s3 = /Command shell session \d+ opened/.test(text);
    const s4 = /uid=0\(root\)/.test(text);
    const running = !!(st.demo_running || st.state === 'booting');
    const states = [
      s1 ? 'done' : (running ? 'active' : ''),
      s2 ? 'done' : (s1 && !s2 ? 'active' : ''),
      s3 ? 'done' : (s1 && !s3 ? 'active' : ''),
      s4 ? 'done' : (s3 && !s4 ? 'active' : ''),
    ];
    $$('#msfSteps .step').forEach((el, i) => {
      el.classList.remove('done', 'active');
      if (states[i]) el.classList.add(states[i]);
    });
    const banner = $('#msfSuccess');
    if (banner) banner.classList.toggle('hidden', !s4);
    if (s4 && state.msf.demoClicked && !state.msf.rootToastShown) {
      state.msf.rootToastShown = true;
      toast('تم فتح جلسة root حقيقية: uid=0(root) على 172.28.0.10', 'ok', 6000);
    }
    if (s4 && state.msf.status && state.msf.status.demo_running && !state.msf.refreshAfterSuccess) {
      // The backend clears demo_running right after the final hostname output;
      // refresh status quickly so the input unlocks without waiting a full poll.
      state.msf.refreshAfterSuccess = setTimeout(() => {
        state.msf.refreshAfterSuccess = null;
        refreshMsfStatus();
      }, 1300);
    }
  }

  function connectMsfStream() {
    if (state.msf.es) return;
    const term = $('#msfTerminal');
    let es;
    try { es = new EventSource('/api/msf/stream'); } catch (e) { return; }
    state.msf.es = es;
    es.onopen = () => {
      resetMsfTerminal('متصل ببثّ msfconsole...');
    };
    es.addEventListener('reset', () => {
      state.msf.text = '';
      resetMsfTerminal('جارٍ إعادة تشغيل جلسة msfconsole...');
      state.msf.rootToastShown = false;
      updateMsfScenario();
    });
    es.addEventListener('data', ev => {
      let chunk = '';
      try { chunk = JSON.parse(ev.data); } catch (_) { return; }
      if (!chunk) return;
      const el = $('#msfTerminal');
      if (!el) return;
      if (!state.msf.text) {
        el.innerHTML = '';
      }
      state.msf.text += chunk;
      const span = document.createElement('span');
      span.textContent = chunk;
      el.appendChild(span);
      // Live terminal: keep the newest real output visible.  When the session
      // is idle the user can freely scroll back; the next output snaps down.
      el.scrollTop = el.scrollHeight;
      requestAnimationFrame(() => { el.scrollTop = el.scrollHeight; });
      updateMsfScenario();
    });
    es.onerror = () => {
      // EventSource retries automatically; status polling keeps UI truthful.
    };
  }

  async function startMsf() {
    try {
      const r = await post('/api/msf/start');
      toast(r.message || 'جارٍ تشغيل msfconsole...', 'ok');
      setTimeout(refreshMsfStatus, 800);
    } catch (e) { toast(e.message || 'فشل بدء msfconsole', 'err'); }
  }

  async function restartMsf() {
    try {
      const r = await post('/api/msf/restart');
      toast(r.message || 'تمت إعادة تشغيل جلسة Metasploit', 'ok');
      state.msf.rootToastShown = false;
      state.msf.demoClicked = false;
      resetMsfTerminal('جارٍ إعادة تشغيل جلسة msfconsole...');
      setTimeout(refreshMsfStatus, 600);
    } catch (e) { toast(e.message || 'فشل إعادة تشغيل msfconsole', 'err'); }
  }

  async function runMsfDemo() {
    if (state.msf.status && state.msf.status.demo_running) { toast('السيناريو قيد التشغيل بالفعل', 'warn'); return; }
    state.msf.demoClicked = true;
    state.msf.rootToastShown = false;
    try {
      const r = await post('/api/msf/demo');
      if (!r || !r.ok) throw new Error((r && r.error) || 'فشل بدء السيناريو');
      toast(r.message || 'بدأ السيناريو الكامل', 'ok', 5000);
      setTimeout(refreshMsfStatus, 500);
    } catch (e) {
      state.msf.demoClicked = false;
      toast(e.message || 'فشل بدء السيناريو', 'err', 6000);
    }
  }

  async function sendMsfCommand(text) {
    const cmd = String(text == null ? '' : text).trim();
    if (!cmd) return;
    const st = state.msf.status || {};
    if (!st.running) { toast('msfconsole غير مشغّل', 'warn'); return; }
    if (st.demo_running) { toast('انتظر انتهاء السيناريو الموجّه أولًا', 'warn'); return; }
    if (state.msf.sending) return;
    state.msf.sending = true;
    try {
      const r = await post('/api/msf/input', { text: cmd });
      if (!r || !r.ok) throw new Error((r && r.error) || 'تعذّر إرسال الأمر');
      const input = $('#msfInput');
      if (input) { input.value = ''; input.focus(); }
    } catch (e) {
      toast(e.message || 'تعذّر إرسال الأمر', 'err');
    } finally {
      state.msf.sending = false;
      renderMsfStatus(state.msf.status);
    }
  }

  /* =========================================================
     INIT / EVENTS
     ========================================================= */
  function bindEvents() {
    // nav
    $$('.nav-item').forEach(btn => btn.addEventListener('click', () => switchTab(btn.dataset.tab)));
    document.addEventListener('click', e => {
      const goto = e.target.closest('[data-goto]');
      if (goto) { e.preventDefault(); switchTab(goto.dataset.goto); }
    });

    // ensure lab
    const ensure = $('#btnEnsure');
    if (ensure) ensure.addEventListener('click', async () => {
      ensure.classList.add('busy');
      try {
        const r = await post('/api/lab/ensure');
        toast(r.message || 'جارٍ تجهيز المعمل...', 'ok', 5200);
        setTimeout(refreshStatus, 2500);
        setTimeout(refreshStatus, 7000);
        setTimeout(refreshMsfStatus, 5000);
      } catch (e) {
        toast(e.message || 'فشل تجهيز المعمل', 'err', 6000);
      } finally {
        setTimeout(() => ensure.classList.remove('busy'), 4000);
      }
    });

    // nmap
    const presetWrap = $('#nmapPresets');
    if (presetWrap) presetWrap.addEventListener('click', e => {
      const card = e.target.closest('.preset-card');
      if (!card) return;
      if (state.nmap.running) { toast('هناك فحص قيد التنفيذ بالفعل', 'warn'); return; }
      runNmap({ preset: card.dataset.preset });
    });
    const nmapCustomBtn = $('#nmapRunCustom');
    const nmapCustom = $('#nmapCustom');
    if (nmapCustomBtn) nmapCustomBtn.addEventListener('click', () => {
      const args = nmapCustom ? nmapCustom.value.trim() : '';
      if (!args) { toast('اكتب خيارات Nmap أولًا', 'warn'); if (nmapCustom) nmapCustom.focus(); return; }
      runNmap({ args });
    });
    if (nmapCustom) nmapCustom.addEventListener('keydown', e => {
      if (e.key === 'Enter') { e.preventDefault(); if (nmapCustomBtn) nmapCustomBtn.click(); }
    });
    const nmapStopBtn = $('#nmapStop');
    if (nmapStopBtn) nmapStopBtn.addEventListener('click', async () => {
      try {
        const r = await post('/api/nmap/stop');
        toast(r.message || 'تم إرسال طلب الإيقاف', 'ok');
      } catch (e) { toast(e.message || 'فشل إيقاف الفحص', 'err'); }
    });
    const nmapHistRefresh = $('#nmapHistRefresh');
    if (nmapHistRefresh) nmapHistRefresh.addEventListener('click', loadNmapHistory);

    // capture
    const capStart = $('#btnCapStart');
    const capStop = $('#btnCapStop');
    if (capStart) capStart.addEventListener('click', startCapture);
    if (capStop) capStop.addEventListener('click', stopCapture);
    const wsGui = $('#btnWiresharkGui');
    if (wsGui) wsGui.addEventListener('click', openWiresharkGui);
    const capHistRefresh = $('#capHistRefresh');
    if (capHistRefresh) capHistRefresh.addEventListener('click', loadCaptureHistory);
    $$('.traffic-btn').forEach(btn => btn.addEventListener('click', () => generateTraffic(btn.dataset.traffic, btn)));
    const followBtn = $('#btnFollow');
    if (followBtn) followBtn.addEventListener('click', followStream);
    const filterBtn = $('#btnFilter');
    if (filterBtn) filterBtn.addEventListener('click', () => applyCaptureFilter(($('#filterInput') && $('#filterInput').value) || ''));
    const filterInput = $('#filterInput');
    if (filterInput) filterInput.addEventListener('keydown', e => {
      if (e.key === 'Enter') { e.preventDefault(); applyCaptureFilter(filterInput.value); }
    });
    const filterChips = $('#filterChips');
    if (filterChips) filterChips.addEventListener('click', e => {
      const chip = e.target.closest('[data-filter]');
      if (!chip) return;
      if (filterInput) filterInput.value = chip.dataset.filter;
      applyCaptureFilter(chip.dataset.filter);
    });

    // openvas
    const ovStart = $('#btnOvStart');
    const ovStop = $('#btnOvStop');
    const ovRefresh = $('#btnOvRefresh');
    const ovReload = $('#btnOvReload');
    if (ovStart) ovStart.addEventListener('click', startOpenVasScan);
    if (ovStop) ovStop.addEventListener('click', stopOpenVasScan);
    if (ovRefresh) ovRefresh.addEventListener('click', () => { refreshOpenVasStatus(); toast('تم تحديث حالة GVM', 'ok', 2200); });
    if (ovReload) ovReload.addEventListener('click', () => loadOpenVasResults(true));
    const ovFilter = $('#ovFilter');
    if (ovFilter) ovFilter.addEventListener('click', e => {
      const b = e.target.closest('[data-sev]');
      if (!b) return;
      state.ov.filter = b.dataset.sev;
      renderOpenVasResults();
    });
    const ovSearch = $('#ovSearch');
    if (ovSearch) ovSearch.addEventListener('input', () => {
      state.ov.search = ovSearch.value;
      renderOpenVasTable();
    });

    // metasploit
    const msfDemo = $('#btnMsfDemo');
    const msfRestart = $('#btnMsfRestart');
    const msfStart = $('#btnMsfStart');
    const msfSend = $('#msfSend');
    const msfInput = $('#msfInput');
    if (msfDemo) msfDemo.addEventListener('click', runMsfDemo);
    if (msfRestart) msfRestart.addEventListener('click', restartMsf);
    if (msfStart) msfStart.addEventListener('click', startMsf);
    if (msfSend) msfSend.addEventListener('click', () => sendMsfCommand(msfInput ? msfInput.value : ''));
    if (msfInput) msfInput.addEventListener('keydown', e => {
      if (e.key === 'Enter') { e.preventDefault(); sendMsfCommand(msfInput.value); }
    });
    $$('.msf-cmd').forEach(btn => btn.addEventListener('click', () => {
      const cmd = btn.dataset.cmd;
      sendMsfCommand(cmd);
    }));
  }

  function init() {
    tickClock();
    setInterval(tickClock, 1000);
    bindEvents();
    loadPresets();
    loadNmapHistory();
    loadCaptureHistory();
    syncCaptureInitial();
    setInterval(captureTick, 700);
    connectMsfStream();
    refreshMsfStatus();
    setInterval(refreshMsfStatus, 2600);
    refreshStatus();
    setInterval(refreshStatus, 5000);
    // Preload GVM status quietly (results load when OpenVAS tab opens)
    setTimeout(() => { refreshOpenVasStatus(); }, 1200);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
