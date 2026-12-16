/* ============================================================
   CyberLab — Arabic RTL interactive report engine
   Pure vanilla JS. Renders all data from window.LAB_DATA.
   ============================================================ */
(() => {
  "use strict";
  const D = window.LAB_DATA || {};
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const num = (n) => Number(n || 0).toLocaleString("en-US");

  const SEV = {
    critical: { ar: "حرجة", color: "#fb7185", cls: "b-crit", cvss: "9.0 – 10.0" },
    high:     { ar: "عالية", color: "#fb923c", cls: "b-high", cvss: "7.0 – 8.9" },
    medium:   { ar: "متوسطة", color: "#fbbf24", cls: "b-med", cvss: "4.0 – 6.9" },
    low:      { ar: "منخفضة", color: "#34d399", cls: "b-low", cvss: "0.1 – 3.9" },
    log:      { ar: "معلوماتية", color: "#60a5fa", cls: "b-info", cvss: "0.0" },
  };

  /* ---------------- donut chart ---------------- */
  function donut(el, segments, centerTop, centerSub, size = 210, thick = 26) {
    if (!el) return;
    const total = segments.reduce((a, s) => a + s.value, 0) || 1;
    const r = (size - thick) / 2 - 4, cx = size / 2, cy = size / 2;
    const circ = 2 * Math.PI * r;
    let off = 0, arcs = "";
    segments.forEach((s) => {
      if (!s.value) return;
      const dash = (s.value / total) * circ;
      arcs += `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${s.color}" stroke-width="${thick}"
        stroke-dasharray="${dash.toFixed(2)} ${(circ - dash).toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}"
        transform="rotate(-90 ${cx} ${cy})" stroke-linecap="butt"></circle>`;
      off += dash;
    });
    el.innerHTML = `<svg viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" role="img" aria-label="${esc(centerSub)}">
      <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="#16213a" stroke-width="${thick}"></circle>
      ${arcs}
      <text x="${cx}" y="${cy - 2}" text-anchor="middle" fill="#e8eefc" font-family="Tajawal,sans-serif" font-size="40" font-weight="900">${esc(centerTop)}</text>
      <text x="${cx}" y="${cy + 26}" text-anchor="middle" fill="#94a3b8" font-family="Tajawal,sans-serif" font-size="13">${esc(centerSub)}</text>
    </svg>`;
  }

  function legend(el, segments) {
    if (!el) return;
    const total = segments.reduce((a, s) => a + s.value, 0) || 1;
    el.innerHTML = segments.map((s) => `
      <div class="row"><span class="sw" style="background:${s.color}"></span>
      <span>${esc(s.name)}</span><span class="val">${num(s.value)} · ${Math.round((s.value / total) * 100)}%</span></div>`).join("");
  }

  /* ---------------- tools ---------------- */
  function renderTools() {
    const b = $("#toolsBody");
    if (!b) return;
    b.innerHTML = (D.tools || []).map((t) => `
      <tr><td><b>${esc(t.name)}</b></td><td class="mono">${esc(t.version)}</td>
      <td class="muted">${esc(t.role)}</td>
      <td><span class="badge b-low"><svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3"><path d="M20 6L9 17l-5-5"/></svg>${esc(t.status)}</span></td></tr>`).join("");
  }

  /* ---------------- ports ---------------- */
  const RISK_AR = { crit: ["حرج", "b-crit"], high: ["مرتفع", "b-high"], med: ["متوسط", "b-med"], low: ["منخفض", "b-low"] };
  const CAT_AR = { web: "Web", remote: "Remote", db: "Database", other: "Other" };

  function renderPorts(filter = "all", q = "") {
    const b = $("#portsBody");
    if (!b) return;
    const term = q.trim().toLowerCase();
    const rows = (D.ports || []).filter((p) => {
      if (filter === "danger" && p.risk !== "crit") return false;
      if (filter !== "all" && filter !== "danger" && p.cat !== filter) return false;
      if (!term) return true;
      return [p.port, p.service, p.product, p.version, p.note].join(" ").toLowerCase().includes(term);
    });
    if (!rows.length) {
      b.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:28px;color:var(--muted)">لا توجد نتائج مطابقة</td></tr>`;
      return;
    }
    b.innerHTML = rows.map((p) => {
      const [rAr, rCls] = RISK_AR[p.risk] || RISK_AR.med;
      const ver = [p.product, p.version].filter(Boolean).join(" ") || "—";
      return `<tr>
        <td><span class="mono" style="font-size:14px;color:#fff;font-weight:700">${p.port}</span><span class="muted small">/tcp</span></td>
        <td><b>${esc(p.service)}</b><div class="small muted mono">${esc(p.raw)}</div></td>
        <td class="muted" style="max-width:330px">${esc(ver)}${p.extra ? ` <span class="small">(${esc(p.extra)})</span>` : ""}</td>
        <td><span class="badge b-gray">${esc(CAT_AR[p.cat] || p.cat)}</span></td>
        <td><span class="badge ${rCls}">${rAr}</span><div class="small muted" style="margin-top:5px;max-width:230px;line-height:1.6">${esc(p.note)}</div></td>
      </tr>`;
    }).join("");
  }

  function renderServiceBars() {
    const el = $("#serviceBars");
    if (!el) return;
    const groups = {};
    (D.ports || []).forEach((p) => { groups[p.cat] = (groups[p.cat] || 0) + 1; });
    const colors = { web: "#22d3ee", remote: "#fb7185", db: "#34d399", other: "#a78bfa" };
    const max = Math.max(...Object.values(groups), 1);
    el.innerHTML = Object.entries(groups).sort((a, b) => b[1] - a[1]).map(([k, v]) => `
      <div class="row"><div class="lbl">${esc(CAT_AR[k] || k)}</div>
      <div class="track"><div class="fill" style="width:${(v / max) * 100}%;background:${colors[k] || "#22d3ee"}"></div></div>
      <div class="val">${v}</div></div>`).join("");
  }

  /* ---------------- wireshark ---------------- */
  function renderProtocols() {
    const p = D.pcap || {};
    const raw = Object.fromEntries((p.protocols || []).map((x) => [x.name, x]));
    const tcpTotal = raw.TCP ? raw.TCP.frames : 0;
    const http = raw.HTTP ? raw.HTTP.frames : 0;
    const ftp = raw.FTP ? raw.FTP.frames : 0;
    const ftpData = raw["FTP-DATA"] ? raw["FTP-DATA"].frames : 0;
    const telnet = raw.Telnet ? raw.Telnet.frames : 0;
    const arp = raw.ARP ? raw.ARP.frames : 0;
    const tcpOther = Math.max(tcpTotal - http - ftp - ftpData - telnet, 0);
    const segments = [
      { name: "TCP (أخرى)", value: tcpOther, color: "#22d3ee" },
      { name: "HTTP", value: http, color: "#a78bfa" },
      { name: "FTP", value: ftp, color: "#34d399" },
      { name: "FTP-DATA", value: ftpData, color: "#fbbf24" },
      { name: "Telnet", value: telnet, color: "#fb7185" },
      { name: "ARP", value: arp, color: "#f472b6" },
    ].filter((s) => s.value > 0);
    donut($("#protoDonut"), segments, num(p.packets || 0), "حزمة ملتقطة", 200, 24);
    legend($("#protoLegend"), segments);
  }

  /* ---------------- openvas ---------------- */
  function renderOpenVAS() {
    const ov = D.openvas || {};
    const sev = ov.severities || {};
    const segments = ["critical", "high", "medium", "low", "log"]
      .map((k) => ({ name: SEV[k].ar, value: sev[k] || 0, color: SEV[k].color }))
      .filter((s) => s.value > 0);
    const total = ov.total || segments.reduce((a, s) => a + s.value, 0);
    if (segments.length) {
      donut($("#sevDonut"), segments, num(total), "ثغرة مكتشفة", 200, 24);
      legend($("#sevLegend"), segments);
    } else {
      const el = $("#sevDonut");
      if (el) el.innerHTML = `<div style="width:200px;height:200px;display:grid;place-items:center;border-radius:50%;border:24px solid #16213a;color:var(--muted);text-align:center;font-size:13px;line-height:1.7">الفحص<br>قيد التشغيل</div>`;
      const lg = $("#sevLegend");
      if (lg) lg.innerHTML = `<div class="row" style="color:var(--muted)">تُحدّث النتائج تلقائياً بعد اكتمال فحص OpenVAS.</div>`;
    }

    const kpi = $("#kpiVulns");
    if (kpi) kpi.textContent = total ? num(total) : "—";
    const kpiF = $("#kpiVulnsFoot");
    if (kpiF && total) kpiF.textContent = `${num(sev.critical || 0)} حرجة · ${num(sev.high || 0)} عالية`;
    const rid = $("#ovReportId");
    if (rid) rid.textContent = ov.report_id || "—";
    const dur = $("#scanDuration");
    if (dur) dur.textContent = ov.duration || "—";
    const st = $("#ovStatus");
    if (st) {
      st.textContent = ov.available ? "مكتمل — تم التصدير" : "قيد التشغيل";
      st.className = "badge " + (ov.available ? "b-low" : "b-med");
    }

    renderVulns("all");

    // severity distribution bars in risk section (top CVSS)
    renderCvssBars();
  }

  function renderVulns(filter = "all") {
    const grid = $("#vulnGrid");
    if (!grid) return;
    const ov = D.openvas || {};
    let list = (ov.vulns || []).slice();
    if (filter !== "all") list = list.filter((v) => v.severity === filter);
    if (!list.length) {
      grid.innerHTML = `<div class="card" style="grid-column:1/-1;text-align:center;padding:34px">
        <div class="card-sub">${ov.available ? "لا توجد ثغرات في هذه الفئة." : "سيتم عرض الثغرات هنا فور اكتمال فحص OpenVAS وربط نتيجة CVSS."}</div></div>`;
      return;
    }
    grid.innerHTML = list.slice(0, 30).map((v) => {
      const s = SEV[v.severity] || SEV.medium;
      return `<div class="vuln ${v.severity}" data-vuln>
        <div class="top">
          <div style="min-width:0"><h4>${esc(v.name)}</h4>
          <div class="meta">
            ${v.cve ? `<span class="badge b-gray mono">${esc(v.cve)}</span>` : ""}
            ${v.port ? `<span class="badge b-cyan mono">${esc(v.port)}</span>` : ""}
            <span class="badge ${s.cls}">${s.ar}</span>
          </div></div>
          <div class="cvss"><div class="score" style="color:${s.color}">${v.cvss ? Number(v.cvss).toFixed(1) : "—"}</div><small>CVSS</small></div>
        </div>
        <p>${esc(v.summary || "")}</p>
        <div class="vuln-solution"><b>الحل:</b><span class="en">${esc(v.solution || "تحديث الخدمة وإغلاق المنفذ غير الضروري.")}</span></div>
      </div>`;
    }).join("");
    $$("[data-vuln]", grid).forEach((el) => el.addEventListener("click", () => el.classList.toggle("open")));
  }

  /* ---------------- risk ---------------- */
  function renderGauge() {
    const el = $("#riskGauge");
    if (!el) return;
    const score = Number((D.openvas && D.openvas.cvss_max) || 10);
    const size = 230, cx = size / 2, cy = size / 2 + 10, r = 88;
    const frac = Math.max(0, Math.min(1, score / 10));
    const ang = Math.PI - Math.PI * frac;
    const x = cx + r * Math.cos(ang), y = cy - r * Math.sin(ang);
    const large = frac > 0.5 ? 1 : 0;
    el.innerHTML = `<svg viewBox="0 0 ${size} ${size * 0.66}" width="${size}" height="${size * 0.66}" role="img" aria-label="CVSS ${score}">
      <defs><linearGradient id="gaugeG" x1="0" x2="1"><stop offset="0" stop-color="#34d399"/><stop offset=".5" stop-color="#fbbf24"/><stop offset="1" stop-color="#fb7185"/></linearGradient></defs>
      <path d="M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}" fill="none" stroke="#16213a" stroke-width="18" stroke-linecap="round"/>
      <path d="M ${cx - r} ${cy} A ${r} ${r} 0 ${large} 1 ${x.toFixed(2)} ${y.toFixed(2)}" fill="none" stroke="url(#gaugeG)" stroke-width="18" stroke-linecap="round"/>
      <text x="${cx}" y="${cy - 12}" text-anchor="middle" fill="#e8eefc" font-family="Tajawal,sans-serif" font-size="44" font-weight="900">${score.toFixed(1)}</text>
      <text x="${cx}" y="${cy + 14}" text-anchor="middle" fill="#94a3b8" font-family="Tajawal,sans-serif" font-size="12">CVSS v3 — أعلى ثغرة</text>
    </svg>`;
  }

  function renderRiskMatrix() {
    const el = $("#riskMatrix");
    if (!el) return;
    const cells = [
      ["منخفض", "منخفض", "متوسط", "مرتفع"],
      ["منخفض", "متوسط", "مرتفع", "حرج"],
      ["متوسط", "مرتفع", "حرج", "حرج"],
      ["مرتفع", "حرج", "حرج", "حرج"],
    ];
    const colors = ["#34d399", "#fbbf24", "#fb923c", "#fb7185"];
    el.innerHTML = `<div class="matrix-wrap">
      <div class="matrix-y">الأثر ←</div>
      <div class="matrix-grid">${cells.map((row, ri) => row.map((lbl, ci) => {
        const hot = (ri + ci) >= 4;
        return `<div class="matrix-cell" style="--mc:${colors[ci]};--mo:${hot ? ".3" : ".12"}">
          <span>${lbl}</span>${(ri === 3 && ci === 3) ? `<b>الهدف</b>` : ""}</div>`;
      }).join("")).join("")}</div>
      <div class="matrix-x">الاحتمالية ←</div>
    </div>`;
  }

  function renderCvssBars() {
    const el = $("#cvssBars");
    if (!el) return;
    const list = (D.openvas && D.openvas.vulns ? D.openvas.vulns.slice() : [])
      .filter((v) => v.cvss)
      .sort((a, b) => b.cvss - a.cvss)
      .slice(0, 7);
    if (!list.length) {
      el.innerHTML = `<div class="card-sub">سيتم عرض أعلى الثغرات حسب CVSS بعد اكتمال الفحص.</div>`;
      return;
    }
    el.innerHTML = `<div class="hbar">${list.map((v) => {
      const s = SEV[v.severity] || SEV.medium;
      return `<div class="row" style="grid-template-columns:minmax(0,1fr) 2.2fr 52px">
        <div class="lbl" style="direction:rtl;text-align:right;font-family:var(--font);color:#cbd5e1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(v.name)}">${esc(v.name)}</div>
        <div class="track"><div class="fill" style="width:${v.cvss * 10}%;background:${s.color}"></div></div>
        <div class="val" style="color:${s.color}">${Number(v.cvss).toFixed(1)}</div></div>`;
    }).join("")}</div>`;
  }

  /* ---------------- counters & animation ---------------- */
  function animateCounters() {
    $$("[data-count]").forEach((el) => {
      if (el.dataset.done || el.id === "kpiVulns") return; // filled from the real OpenVAS total
      const target = Number(el.dataset.count || 0);
      if (!target) { el.textContent = "0"; el.dataset.done = "1"; return; }
      const t0 = performance.now(), dur = 1300;
      const tick = (t) => {
        const k = Math.min(1, (t - t0) / dur);
        const eased = 1 - Math.pow(1 - k, 3);
        el.textContent = Math.round(target * eased).toLocaleString("en-US");
        if (k < 1) requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
      el.dataset.done = "1";
    });
  }

  function setupReveal() {
    const els = $$(".reveal");
    if (!("IntersectionObserver" in window)) { els.forEach((e) => e.classList.add("in")); return; }
    const io = new IntersectionObserver((entries) => {
      entries.forEach((en) => {
        if (en.isIntersecting) { en.target.classList.add("in"); io.unobserve(en.target); }
      });
    }, { threshold: 0.08, rootMargin: "0px 0px -40px 0px" });
    els.forEach((e) => io.observe(e));
  }

  function setupScroll() {
    const bar = $("#scrollProgress");
    const sections = $$("main section[id]");
    const navLinks = $$("#nav a");
    const onScroll = () => {
      const h = document.documentElement;
      const max = h.scrollHeight - h.clientHeight;
      if (bar) bar.style.width = `${max > 0 ? (h.scrollTop / max) * 100 : 0}%`;
      let cur = sections[0] && sections[0].id;
      const y = window.scrollY + 140;
      sections.forEach((s) => { if (s.offsetTop <= y) cur = s.id; });
      navLinks.forEach((a) => a.classList.toggle("active", a.getAttribute("href") === `#${cur}`));
    };
    let ticking = false;
    window.addEventListener("scroll", () => {
      if (!ticking) { ticking = true; requestAnimationFrame(() => { onScroll(); ticking = false; }); }
    }, { passive: true });
    onScroll();
  }

  function setupLightbox() {
    const lb = $("#lightbox"), img = $("#lbImg"), close = $("#lbClose");
    if (!lb || !img) return;
    $$(".shot").forEach((s) => s.addEventListener("click", () => {
      const src = s.dataset.img || (s.querySelector("img") || {}).src;
      if (!src) return;
      img.src = src;
      lb.classList.add("open");
      document.body.style.overflow = "hidden";
    }));
    const shut = () => { lb.classList.remove("open"); document.body.style.overflow = ""; img.src = ""; };
    if (close) close.addEventListener("click", shut);
    lb.addEventListener("click", (e) => { if (e.target === lb) shut(); });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") shut(); });
  }

  function setupFilters() {
    $$("[data-filter]").forEach((btn) => btn.addEventListener("click", () => {
      $$("[data-filter]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderPorts(btn.dataset.filter, $("#portSearch") ? $("#portSearch").value : "");
    }));
    const search = $("#portSearch");
    if (search) search.addEventListener("input", () => {
      const active = $("[data-filter].active");
      renderPorts(active ? active.dataset.filter : "all", search.value);
    });
    $$("[data-vfilter]").forEach((btn) => btn.addEventListener("click", () => {
      $$("[data-vfilter]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderVulns(btn.dataset.vfilter);
    }));
  }

  /* ---------------- boot ---------------- */
  function boot() {
    renderTools();
    renderPorts();
    renderServiceBars();
    renderProtocols();
    renderOpenVAS();
    renderGauge();
    renderRiskMatrix();
    setupReveal();
    setupScroll();
    setupLightbox();
    setupFilters();
    setTimeout(animateCounters, 350);
    // update meta report id
    const ridEl = $("#ovReportId");
    if (ridEl && D.openvas && D.openvas.report_id) ridEl.textContent = D.openvas.report_id;
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();
