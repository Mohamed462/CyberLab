#!/usr/bin/env bash
# CyberLab Live — تشغيل منصة العرض الحيّة
set -euo pipefail
cd "$(dirname "$0")"

SUDO_PASS="${SUDO_PASS:-kali}"
PORT="${PORT:-8080}"
HOST="${HOST:-127.0.0.1}"
PY="$(command -v python3)"

# Load optional local secrets (e.g. GVM_PASS) without committing them.
if [ -f "$PWD/platform/.env" ]; then
  set -a
  # shellcheck disable=SC1091
  . "$PWD/platform/.env"
  set +a
fi

cat <<EOF
╔══════════════════════════════════════════════════════════════╗
   CyberLab Live — منصة العرض الحيّة  (Nmap · Wireshark · OpenVAS · Metasploit)
   Case 1 — Legacy File Server · FTP · SMB/Samba · Telnet
   الرابط:  http://127.0.0.1:${PORT}
   للإيقاف: Ctrl+C
╚══════════════════════════════════════════════════════════════╝
EOF

if [ "$(id -u)" -ne 0 ]; then
  echo "🔐 تشغيل الأدوات الحقيقية (Nmap/Tshark/GVM) يحتاج صلاحيات root — يتم رفع الصلاحية تلقائيًا..."
  exec sudo -S env SUDO_PASS="$SUDO_PASS" PORT="$PORT" HOST="$HOST" \
    GVM_USER="${GVM_USER:-admin}" GVM_PASS="${GVM_PASS:-}" \
    PYTHONUNBUFFERED=1 "$PY" "$PWD/platform/server.py" <<< "$SUDO_PASS"
else
  exec env SUDO_PASS="$SUDO_PASS" PORT="$PORT" HOST="$HOST" \
    GVM_USER="${GVM_USER:-admin}" GVM_PASS="${GVM_PASS:-}" \
    PYTHONUNBUFFERED=1 "$PY" "$PWD/platform/server.py"
fi
