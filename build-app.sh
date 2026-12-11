#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

OS="$(uname -s 2>/dev/null || echo unknown)"
case "$OS" in
  Linux*)  PLATFORM="linux";   OUT="kerbreaper" ;;
  Darwin*) PLATFORM="macos";   OUT="kerbreaper" ;;
  MINGW*|MSYS*|CYGWIN*) PLATFORM="windows"; OUT="kerbreaper.exe" ;;
  *) echo "[-] Unsupported system: $OS"; exit 1 ;;
esac

echo "[*] System: $PLATFORM"
echo "[*] Output: dist/$OUT"

if command -v python3 >/dev/null 2>&1; then
  PY="python3"
elif command -v python >/dev/null 2>&1; then
  PY="python"
else
  echo "[-] Python not found. Install Python 3.9+ first."
  exit 1
fi
echo "[+] Python: $($PY --version)"

if [ ! -d ".venv" ]; then
  echo "[*] Creating .venv ..."
  "$PY" -m venv .venv
fi

if [ "$PLATFORM" = "windows" ]; then
  VPY=".venv/Scripts/python.exe"
else
  VPY=".venv/bin/python"
fi

echo "[*] Installing dependencies ..."
"$VPY" -m pip install -q --upgrade pip
"$VPY" -m pip install -q -e . pyinstaller

echo "[*] Building $OUT ..."
"$VPY" -m PyInstaller --noconfirm --clean --onefile \
  --name kerbreaper \
  --paths src \
  --collect-all impacket \
  --collect-all ldap3 \
  --collect-all pyasn1 \
  --hidden-import impacket.krb5.ccache \
  --hidden-import impacket.krb5.kerberosv5 \
  --hidden-import impacket.krb5.types \
  --hidden-import impacket.krb5.asn1 \
  --hidden-import impacket.spnego \
  --hidden-import impacket.smbconnection \
  --hidden-import kerbreaper.cli \
  --hidden-import kerbreaper.kerberos \
  --hidden-import kerbreaper.ldap_client \
  --hidden-import kerbreaper.logger \
  entry.py

echo "[+] Done: dist/$OUT"
if [ "$PLATFORM" = "linux" ]; then
  echo "    Install: sudo cp dist/kerbreaper /usr/local/bin/"
  echo "    Run:     kerbreaper --help"
elif [ "$PLATFORM" = "macos" ]; then
  echo "    Install: sudo cp dist/kerbreaper /usr/local/bin/"
  echo "    Run:     kerbreaper --help"
else
  echo "    Run:     dist\\kerbreaper.exe --help"
fi
