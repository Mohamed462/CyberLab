#!/usr/bin/env python3
"""Design system + SVG graphics for the Arabic cyber-security report."""
from __future__ import annotations
import math, html

BG = "#05070f"
PANEL = "#0b1222"
PANEL2 = "#0f172a"
STROKE = "#1e293b"
TEXT = "#e2e8f0"
MUTED = "#94a3b8"
CYAN = "#22d3ee"
VIOLET = "#a78bfa"
GREEN = "#34d399"
AMBER = "#fbbf24"
RED = "#fb7185"
BLUE = "#60a5fa"
PINK = "#f472b6"

FONT = "Tajawal, Almarai, 'DejaVu Sans', sans-serif"
MONO = "'DejaVu Sans Mono', monospace"


def esc(s):
    return html.escape(str(s))


def icon(name: str, x: float, y: float, size: float = 32, color: str = CYAN):
    """Simple line icons drawn with paths, 24x24 viewbox scaled into size."""
    paths = {
        "terminal": '<path d="M4 17l6-5-6-5"/><path d="M12 19h8"/>',
        "shield": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/>',
        "server": '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
        "network": '<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 7.5v5M12 12.5L6 17M12 12.5l6 4.5"/>',
        "bug": '<path d="M8 9a4 4 0 118 0v6a4 4 0 11-8 0z"/><path d="M8 12H3M21 12h-5M8 16l-4 2M20 18l-4-2M8 8L4 6M20 6l-4 2"/>',
        "eye": '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
        "lock": '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 118 0v4"/>',
        "bolt": '<path d="M13 2L4 14h7l-1 8 9-12h-7z"/>',
        "check": '<path d="M20 6L9 17l-5-5"/>',
        "warn": '<path d="M12 2L1 21h22z"/><path d="M12 9v5M12 17h.01"/>',
        "chart": '<path d="M3 3v18h18"/><path d="M7 15l4-5 3 3 5-7"/>',
        "target": '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1.5"/>',
        "file": '<path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/><path d="M14 2v6h6"/>',
    }
    p = paths.get(name, paths["check"])
    return f'<g transform="translate({x},{y}) scale({size/24})" fill="none" stroke="{color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">{p}</g>'


def topology_svg() -> str:
    W, H = 1600, 780
    node_kali = (90, 280, 360, 220)
    node_target = (1110, 280, 420, 220)
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}">
<defs>
  <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
    <stop offset="0" stop-color="#070b16"/><stop offset=".55" stop-color="#05070f"/><stop offset="1" stop-color="#0a0f1f"/>
  </linearGradient>
  <linearGradient id="cyanviolet" x1="0" y1="0" x2="1" y2="1">
    <stop offset="0" stop-color="{CYAN}"/><stop offset="1" stop-color="{VIOLET}"/>
  </linearGradient>
  <linearGradient id="redviolet" x1="0" y1="0" x2="1" y2="1">
    <stop offset="0" stop-color="{RED}"/><stop offset="1" stop-color="{VIOLET}"/>
  </linearGradient>
  <filter id="glow"><feGaussianBlur stdDeviation="6" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
  <filter id="soft"><feDropShadow dx="0" dy="18" stdDeviation="18" flood-color="#000" flood-opacity=".55"/></filter>
  <pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse">
    <path d="M40 0H0V40" fill="none" stroke="#94a3b8" stroke-opacity=".07" stroke-width="1"/>
  </pattern>
  <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
    <path d="M0 0L10 5L0 10z" fill="{CYAN}"/>
  </marker>
  <marker id="arrowR" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
    <path d="M0 0L10 5L0 10z" fill="{RED}"/>
  </marker>
</defs>
<rect width="{W}" height="{H}" fill="url(#bg)"/><rect width="{W}" height="{H}" fill="url(#grid)"/>
<circle cx="170" cy="120" r="260" fill="{CYAN}" opacity=".05"/><circle cx="1450" cy="660" r="300" fill="{VIOLET}" opacity=".06"/>

<text x="{W-70}" y="86" text-anchor="end" fill="{TEXT}" font-family="{FONT}" font-size="44" font-weight="800">طوبولوجيا الشبكة المعملية</text>
<text x="{W-70}" y="128" text-anchor="end" fill="{MUTED}" font-family="{FONT}" font-size="20">بيئة Docker معزولة — شبكة labnet 172.28.0.0/24</text>
<g transform="translate({W-70},160)"><rect x="-250" y="0" width="250" height="36" rx="18" fill="rgba(34,211,238,.08)" stroke="rgba(34,211,238,.35)"/>
<circle cx="-222" cy="18" r="5" fill="{GREEN}"/><text x="-206" y="24" fill="{CYAN}" font-family="{FONT}" font-size="15" font-weight="700">شبكة معزولة · مصرّح بالاختبار</text></g>

<!-- links -->
<path d="M450 360 C 590 360, 650 330, 790 350" fill="none" stroke="{CYAN}" stroke-width="2.5" stroke-dasharray="10 10" marker-end="url(#arrow)" opacity=".9">
  <animate attributeName="stroke-dashoffset" from="0" to="-40" dur="1.6s" repeatCount="indefinite"/>
</path>
<path d="M450 425 C 600 425, 650 465, 790 455" fill="none" stroke="{VIOLET}" stroke-width="2.5" stroke-dasharray="10 10" marker-end="url(#arrow)" opacity=".9">
  <animate attributeName="stroke-dashoffset" from="0" to="-40" dur="1.9s" repeatCount="indefinite"/>
</path>
<path d="M810 350 C 960 330, 1010 360, 1150 360" fill="none" stroke="{CYAN}" stroke-width="2.5" stroke-dasharray="10 10" marker-end="url(#arrow)" opacity=".9">
  <animate attributeName="stroke-dashoffset" from="0" to="-40" dur="1.7s" repeatCount="indefinite"/>
</path>
<path d="M810 455 C 960 465, 1010 425, 1150 425" fill="none" stroke="{RED}" stroke-width="2.5" stroke-dasharray="10 10" marker-end="url(#arrowR)" opacity=".9">
  <animate attributeName="stroke-dashoffset" from="0" to="-40" dur="2s" repeatCount="indefinite"/>
</path>

<g font-family="{FONT}" font-size="14" font-weight="700">
  <rect x="540" y="292" width="172" height="32" rx="16" fill="#0b1222" stroke="rgba(34,211,238,.35)"/>
  <text x="626" y="313" text-anchor="middle" fill="{CYAN}">Nmap · OpenVAS</text>
  <rect x="532" y="466" width="170" height="32" rx="16" fill="#0b1222" stroke="rgba(167,139,250,.35)"/>
  <text x="617" y="487" text-anchor="middle" fill="{VIOLET}">Wireshark · PCAP</text>
  <rect x="930" y="292" width="150" height="32" rx="16" fill="#0b1222" stroke="rgba(34,211,238,.35)"/>
  <text x="1005" y="313" text-anchor="middle" fill="{CYAN}">فحص الثغرات</text>
  <rect x="930" y="466" width="150" height="32" rx="16" fill="#0b1222" stroke="rgba(251,113,133,.4)"/>
  <text x="1005" y="487" text-anchor="middle" fill="{RED}">اختبار الاستغلال</text>
</g>

<!-- Kali node -->
<g filter="url(#soft)">
<rect x="{node_kali[0]}" y="{node_kali[1]}" width="{node_kali[2]}" height="{node_kali[3]}" rx="24" fill="#0b1222" stroke="rgba(34,211,238,.35)" stroke-width="1.5"/>
<rect x="{node_kali[0]}" y="{node_kali[1]}" width="{node_kali[2]}" height="6" rx="3" fill="url(#cyanviolet)"/>
</g>
{icon("terminal", node_kali[0]+26, node_kali[1]+34, 42, CYAN)}
<text x="{node_kali[0]+84}" y="{node_kali[1]+62}" fill="{TEXT}" font-family="{FONT}" font-size="28" font-weight="800">Kali Linux</text>
<text x="{node_kali[0]+84}" y="{node_kali[1]+92}" fill="{MUTED}" font-family="{MONO}" font-size="16">172.28.0.1 · attacker</text>
<g font-family="{FONT}" font-size="14" font-weight="700">
  <rect x="{node_kali[0]+26}" y="{node_kali[1]+124}" width="86" height="32" rx="10" fill="rgba(34,211,238,.10)" stroke="rgba(34,211,238,.3)"/><text x="{node_kali[0]+69}" y="{node_kali[1]+145}" text-anchor="middle" fill="{CYAN}">Nmap</text>
  <rect x="{node_kali[0]+120}" y="{node_kali[1]+124}" width="112" height="32" rx="10" fill="rgba(52,211,153,.10)" stroke="rgba(52,211,153,.3)"/><text x="{node_kali[0]+176}" y="{node_kali[1]+145}" text-anchor="middle" fill="{GREEN}">Wireshark</text>
  <rect x="{node_kali[0]+240}" y="{node_kali[1]+124}" width="92" height="32" rx="10" fill="rgba(167,139,250,.10)" stroke="rgba(167,139,250,.3)"/><text x="{node_kali[0]+286}" y="{node_kali[1]+145}" text-anchor="middle" fill="{VIOLET}">OpenVAS</text>
  <rect x="{node_kali[0]+26}" y="{node_kali[1]+168}" width="120" height="32" rx="10" fill="rgba(251,113,133,.10)" stroke="rgba(251,113,133,.3)"/><text x="{node_kali[0]+86}" y="{node_kali[1]+189}" text-anchor="middle" fill="{RED}">Metasploit</text>
</g>

<!-- switch -->
<g filter="url(#soft)">
<circle cx="800" cy="402" r="78" fill="#0b1222" stroke="rgba(167,139,250,.45)" stroke-width="1.5"/>
<circle cx="800" cy="402" r="64" fill="none" stroke="rgba(167,139,250,.18)" stroke-dasharray="4 6"/>
</g>
{icon("network", 776, 362, 48, VIOLET)}
<text x="800" y="444" text-anchor="middle" fill="{TEXT}" font-family="{FONT}" font-size="17" font-weight="800">labnet</text>
<text x="800" y="466" text-anchor="middle" fill="{MUTED}" font-family="{MONO}" font-size="12">bridge · /24</text>

<!-- target node -->
<g filter="url(#soft)">
<rect x="{node_target[0]}" y="{node_target[1]}" width="{node_target[2]}" height="{node_target[3]}" rx="24" fill="#0b1222" stroke="rgba(251,113,133,.4)" stroke-width="1.5"/>
<rect x="{node_target[0]}" y="{node_target[1]}" width="{node_target[2]}" height="6" rx="3" fill="url(#redviolet)"/>
</g>
{icon("server", node_target[0]+26, node_target[1]+34, 42, RED)}
<text x="{node_target[0]+84}" y="{node_target[1]+62}" fill="{TEXT}" font-family="{FONT}" font-size="28" font-weight="800">Metasploitable 2</text>
<text x="{node_target[0]+84}" y="{node_target[1]+92}" fill="{MUTED}" font-family="{MONO}" font-size="16">172.28.0.10 · target</text>
<g font-family="{FONT}" font-weight="700">
  <rect x="{node_target[0]+22}" y="{node_target[1]+124}" width="126" height="34" rx="10" fill="rgba(251,113,133,.10)" stroke="rgba(251,113,133,.35)"/>
  <text x="{node_target[0]+85}" y="{node_target[1]+146}" text-anchor="middle" fill="{RED}" font-size="14">25 منفذاً</text>
  <rect x="{node_target[0]+162}" y="{node_target[1]+124}" width="196" height="34" rx="10" fill="rgba(251,191,36,.08)" stroke="rgba(251,191,36,.3)"/>
  <text x="{node_target[0]+260}" y="{node_target[1]+146}" text-anchor="middle" fill="{AMBER}" font-size="14">Samba 3.0.20</text>
  <rect x="{node_target[0]+22}" y="{node_target[1]+170}" width="290" height="32" rx="10" fill="rgba(167,139,250,.10)" stroke="rgba(167,139,250,.3)"/>
  <text x="{node_target[0]+167}" y="{node_target[1]+191}" text-anchor="middle" fill="{VIOLET}" font-size="14">vsFTPd 2.3.4 · root shell CVE-2007-2447</text>
</g>

<!-- bottom facts -->
<g font-family="{FONT}">
  <g transform="translate(90,610)"><rect width="440" height="92" rx="18" fill="#0b1222" stroke="{STROKE}"/>
    {icon("shield", 22, 26, 36, GREEN)}<text x="76" y="40" fill="{TEXT}" font-size="19" font-weight="800">عزل كامل عن الشبكات الخارجية</text><text x="76" y="66" fill="{MUTED}" font-size="15">Docker bridge مخصص للاختبار فقط</text></g>
  <g transform="translate(570,610)"><rect width="440" height="92" rx="18" fill="#0b1222" stroke="{STROKE}"/>
    {icon("file", 22, 26, 36, CYAN)}<text x="76" y="40" fill="{TEXT}" font-size="19" font-weight="800">أدلة تنفيذ حقيقية</text><text x="76" y="66" fill="{MUTED}" font-size="15">PCAP · نتائج فحص · جلسة استغلال</text></g>
  <g transform="translate(1050,610)"><rect width="460" height="92" rx="18" fill="#0b1222" stroke="{STROKE}"/>
    {icon("bolt", 22, 26, 36, AMBER)}<text x="76" y="40" fill="{TEXT}" font-size="19" font-weight="800">سلسلة هجوم مترابطة</text><text x="76" y="66" fill="{MUTED}" font-size="15">اكتشاف ← تحليل ← ثغرات ← استغلال</text></g>
</g>
</svg>'''


def donut_svg(segments, size=420, thickness=44, center="", center_sub="", colors=None):
    """segments: list of (label, value, color)"""
    total = sum(v for _, v, _ in segments) or 1
    r = (size - thickness) / 2 - 16
    cx = cy = size / 2
    circ = 2 * math.pi * r
    off = 0.0
    arcs = []
    for label, val, color in segments:
        frac = val / total
        dash = frac * circ
        arcs.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{color}" stroke-width="{thickness}" '
                    f'stroke-dasharray="{dash:.2f} {circ-dash:.2f}" stroke-dashoffset="{-off:.2f}" transform="rotate(-90 {cx} {cy})" stroke-linecap="butt"/>')
        off += dash
    legend = []
    ly = 30
    for label, val, color in segments:
        pct = 100 * val / total
        legend.append(f'<circle cx="26" cy="{ly-5}" r="6" fill="{color}"/><text x="44" y="{ly}" fill="{MUTED}" font-family="{FONT}" font-size="17">{esc(label)}</text><text x="{size-20}" y="{ly}" text-anchor="end" fill="{TEXT}" font-family="{FONT}" font-size="17" font-weight="700">{val} · {pct:.0f}%</text>')
        ly += 34
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size+len(segments)*0}" width="{size}" height="{size}">
<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="#16213a" stroke-width="{thickness}"/>
{''.join(arcs)}
<text x="{cx}" y="{cy-4}" text-anchor="middle" fill="{TEXT}" font-family="{FONT}" font-size="54" font-weight="900">{center}</text>
<text x="{cx}" y="{cy+34}" text-anchor="middle" fill="{MUTED}" font-family="{FONT}" font-size="17">{center_sub}</text>
</svg>'''


def bars_svg(items, width=760, row=42):
    """items: list of (label, value, color)"""
    maxv = max((v for _, v, _ in items), default=1)
    h = row * len(items) + 30
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {h}" width="{width}" height="{h}">']
    for i, (label, val, color) in enumerate(items):
        y = 10 + i * row
        bw = (width - 280) * val / maxv
        out.append(f'<text x="{width-10}" y="{y+18}" text-anchor="end" fill="{MUTED}" font-family="{FONT}" font-size="16">{esc(label)}</text>')
        out.append(f'<rect x="0" y="{y+4}" width="{width-300}" height="18" rx="9" fill="#16213a"/>')
        out.append(f'<rect x="0" y="{y+4}" width="{bw:.1f}" height="18" rx="9" fill="{color}"/>')
        out.append(f'<text x="{bw+10:.1f}" y="{y+18}" fill="{TEXT}" font-family="{FONT}" font-size="15" font-weight="700">{val}</text>')
    out.append('</svg>')
    return ''.join(out)


def gauge_svg(score=9.8, size=360, label="خطورة إجمالية", sub="CVSS"):
    r = 130
    cx = cy = size / 2
    start = math.pi
    end = 0
    frac = max(0.0, min(1.0, score / 10))
    ang = start + (end - start) * frac
    x = cx + r * math.cos(ang)
    y = cy - r * math.sin(ang)
    large = 1 if frac > .5 else 0
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size*.72}" width="{size}" height="{size*.72}">
<defs><linearGradient id="gauge" x1="0" x2="1"><stop offset="0" stop-color="{GREEN}"/><stop offset=".5" stop-color="{AMBER}"/><stop offset="1" stop-color="{RED}"/></linearGradient></defs>
<path d="M {cx-r} {cy} A {r} {r} 0 0 1 {cx+r} {cy}" fill="none" stroke="#16213a" stroke-width="26" stroke-linecap="round"/>
<path d="M {cx-r} {cy} A {r} {r} 0 {large} 1 {x:.2f} {y:.2f}" fill="none" stroke="url(#gauge)" stroke-width="26" stroke-linecap="round"/>
<text x="{cx}" y="{cy-14}" text-anchor="middle" fill="{TEXT}" font-family="{FONT}" font-size="58" font-weight="900">{score}</text>
<text x="{cx}" y="{cy+20}" text-anchor="middle" fill="{MUTED}" font-family="{FONT}" font-size="17">{esc(sub)}</text>
<text x="{cx}" y="{cy+62}" text-anchor="middle" fill="{RED}" font-family="{FONT}" font-size="20" font-weight="800">{esc(label)}</text>
</svg>'''


def risk_matrix_svg(size=520):
    cells = [
        ("منخفض", "متوسط", "مرتفع", "حرج"),
        ("منخفض", "متوسط", "مرتفع", "حرج"),
        ("متوسط", "متوسط", "مرتفع", "حرج"),
        ("متوسط", "مرتفع", "حرج", "حرج"),
    ]
    cols = [GREEN, AMBER, "#fb923c", RED]
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" width="{size}" height="{size}">']
    pad = 54
    cw = (size - pad - 12) / 4
    for r in range(4):
        for c in range(4):
            x = pad + c * cw
            y = 8 + r * cw
            out.append(f'<rect x="{x}" y="{y}" width="{cw-6}" height="{cw-6}" rx="10" fill="{cols[c]}" opacity="{0.12 + 0.05*(3-r)}" stroke="{cols[c]}" stroke-opacity=".35"/>')
    out.append(f'<text x="{size/2}" y="{size-10}" text-anchor="middle" fill="{MUTED}" font-family="{FONT}" font-size="16">الاحتمالية ←</text>')
    out.append(f'<text x="16" y="{size/2}" text-anchor="middle" fill="{MUTED}" font-family="{FONT}" font-size="16" transform="rotate(-90 16 {size/2})">الأثر ←</text>')
    out.append('</svg>')
    return ''.join(out)


if __name__ == "__main__":
    import pathlib
    out = pathlib.Path(__file__).resolve().parent.parent / "report" / "assets"
    out.mkdir(parents=True, exist_ok=True)
    (out / "topology.svg").write_text(topology_svg(), encoding="utf-8")
    (out / "severity_donut.svg").write_text(donut_svg([
        ("حرجة", 4, RED), ("عالية", 9, "#fb923c"), ("متوسطة", 12, AMBER), ("منخفضة", 7, GREEN)
    ], center="32", center_sub="ثغرة"), encoding="utf-8")
    (out / "services_bars.svg").write_text(bars_svg([
        ("HTTP / Web", 4, CYAN), ("FTP", 2, VIOLET), ("Samba / SMB", 2, RED), ("IRC", 2, AMBER), ("قواعد بيانات", 2, GREEN), ("أخرى", 13, BLUE)
    ]), encoding="utf-8")
    (out / "gauge.svg").write_text(gauge_svg(9.8), encoding="utf-8")
    print("graphics written")
